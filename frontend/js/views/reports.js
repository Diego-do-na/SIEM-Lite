// Reports: the weekly summaries written by Amazon Bedrock, each with a PDF built by the renderer Lambda.
//
// Two pages, each a full screen of its own:
//   #/reports          the list of weeks
//   #/reports/<date>   one report (the date is the last day of the week, UTC), opened as a page
//
// The PDF link is a presigned S3 URL that expires after a few minutes, so it is requested when the button is pressed,
// never when the page loads. Following it is a navigation (the file is served as an attachment), not a fetch.

import * as data from "../data.js";
import { isMock } from "../api.js";
import { el, icon, ICONS, SEVERITIES, sevClass, plural, fmtNum } from "../dom.js";
import { emptyBlock } from "../charts.js";
import { entityLink } from "../links.js";
import { panel, pageHead, statCard, techChip } from "./ui.js";

const EMPTY_TEXT = "No weekly reports yet. The first one is generated on Sunday 07:00 UTC, or run scripts/run-weekly-report.sh.";
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

const range = (r) => r.periodStart + " – " + r.periodEnd;
const sevName = (sev) => sev.charAt(0) + sev.slice(1).toLowerCase();

// A severity with its count, only for severities that occurred
function severityPills(bySeverity) {
    const pills = SEVERITIES.filter((s) => Number((bySeverity || {})[s]) > 0).map((s) =>
        el("span", { class: "sev", vars: { "--c": "var(--sev-" + sevClass(s) + ")" }, text: sevName(s) + " " + fmtNum(bySeverity[s]) }));
    return el("span", { class: "report-sev" }, pills);
}

function pdfBadge(ready) {
    return el("span", { class: "pill report-pdf" + (ready ? " ready" : ""), text: ready ? "PDF" : "Rendering…" });
}

function row(item) {
    const known = item.total !== undefined && item.total !== null;
    return el("a", { class: "report-row", href: "#/reports/" + encodeURIComponent(item.date), "aria-label": "Open the report for the week " + range(item) }, [
        el("span", { class: "doc" }, [icon(ICONS.reports)]),
        el("span", { class: "report-meta" }, [
            el("b", { text: range(item) }),
            el("small", { text: known ? plural(Number(item.total), "incident") : "Summary not loaded" })
        ]),
        known ? severityPills(item.bySeverity) : null,
        pdfBadge(item.hasPdf),
        el("span", { class: "go" }, [icon(ICONS.chevronRight)])
    ]);
}

function listPage(root) {
    const list = panel({ title: "Weekly reports", sub: "Newest first. Each report opens on its own page", expandable: false });
    root.append(pageHead("Reports", "Weekly summaries written by Amazon Bedrock, as PDF"), list.root);
    list.load(() => data.reports(), (res) => {
        if (!res.items.length) {
            list.empty(EMPTY_TEXT);
            return;
        }
        list.show(el("div", { class: "report-list" }, res.items.map(row)));
        list.note("Totals are read for the 12 newest weeks. The PDF appears a few seconds after the report data.");
    });
}

// ---------- One report ----------

function narrativeBlock(narrative) {
    const parts = [["Overview", narrative.overview], ["Patterns", narrative.patterns], ["Recommendation", narrative.recommendation]];
    return el("div", { class: "report-text" }, parts.map(([title, text]) => el("div", {}, [
        el("h3", { text: title }),
        el("p", { text: text || "Not available." })
    ])));
}

function ipTable(items) {
    if (!items.length) return emptyBlock("No source IPs this week.");
    return el("div", { class: "table-wrap" }, [el("table", { class: "table" }, [
        el("thead", {}, [el("tr", {}, [el("th", { scope: "col", text: "Source IP" }), el("th", { scope: "col", class: "num", text: "Incidents" })])]),
        el("tbody", {}, items.map((i) => el("tr", {}, [el("td", {}, [entityLink("ip", i.ip)]), el("td", { class: "num", text: fmtNum(i.count) })])))
    ])]);
}

function techniqueTable(items) {
    if (!items.length) return emptyBlock("No techniques this week.");
    return el("div", { class: "table-wrap" }, [el("table", { class: "table" }, [
        el("thead", {}, [el("tr", {}, [el("th", { scope: "col", text: "Technique" }), el("th", { scope: "col", text: "Name" }), el("th", { scope: "col", class: "num", text: "Incidents" })])]),
        el("tbody", {}, items.map((t) => el("tr", {}, [el("td", {}, [techChip(t.id)]), el("td", { text: t.name || "–" }), el("td", { class: "num", text: fmtNum(t.count) })])))
    ])]);
}

function section(title, sub, body) {
    const card = panel({ title, sub, expandable: false });
    card.show(body);
    return card.root;
}

function kpis(report) {
    const cards = [statCard("Incidents", fmtNum(report.total), "In the 7 days")];
    SEVERITIES.forEach((s) => {
        const card = statCard(sevName(s), fmtNum((report.bySeverity || {})[s]), "");
        card.style.setProperty("--c", "var(--sev-" + sevClass(s) + ")");
        cards.push(card);
    });
    return el("div", { class: "grid-stats-5" }, cards);
}

function downloadButton(date, report, note) {
    const button = el("button", { class: "btn btn-primary", type: "button", disabled: !report.hasPdf }, [icon(ICONS.download), report.hasPdf ? "Download PDF" : "PDF rendering…"]);
    button.addEventListener("click", async () => {
        button.disabled = true;
        note.textContent = "";
        try {
            // A fresh link every time: it is valid for 5 minutes only
            const fresh = await data.report(date);
            if (!fresh.pdfUrl) note.textContent = "The PDF is not ready yet. Try again in a minute.";
            else if (isMock()) note.textContent = "Demo mode: there is no PDF file behind this button.";
            else window.location.assign(fresh.pdfUrl);
        } catch (err) {
            note.textContent = "Could not get the download link. " + (err && err.message ? err.message : "");
        } finally {
            button.disabled = false;
        }
    });
    return button;
}

function detailPage(root, date) {
    const back = el("a", { class: "back", href: "#/reports" }, [icon(ICONS.chevronLeft), "All reports"]);
    const slot = el("div", {});
    root.append(back, slot);

    async function run() {
        slot.replaceChildren(el("div", { class: "skel", vars: { "--h": "320px" } }));
        if (!DATE_PATTERN.test(date)) {
            slot.replaceChildren(pageHead("Report not found", "The address of this report is not a date."));
            return;
        }
        try {
            const report = await data.report(date);
            const note = el("p", { class: "sub report-note", role: "status" });
            const head = pageHead("Weekly report", range(report) + " (UTC) · generated " + String(report.generatedAt).replace("T", " ").replace("Z", " UTC"),
                el("div", { class: "report-actions" }, [downloadButton(date, report, note), note]));
            slot.replaceChildren(
                head,
                kpis(report),
                section("Executive summary", report.model ? "Written by Amazon Bedrock (" + report.model + ") from aggregated statistics only" : "No incidents, so no model was called", narrativeBlock(report.narrative || {})),
                el("div", { class: "grid-2 spaced" }, [
                    section("Top source IPs", "Incidents per address", ipTable(report.topIps || [])),
                    section("Top MITRE ATT&CK techniques", "Incidents per technique", techniqueTable(report.topTechniques || []))
                ])
            );
        } catch (err) {
            if (err.status === 404) {
                slot.replaceChildren(pageHead("Report not found", "There is no report for " + date + "."));
                return;
            }
            slot.replaceChildren(el("div", { class: "error-box" }, [
                el("p", { text: "Could not load this report. " + (err && err.message ? err.message : "") }),
                el("button", { class: "btn", type: "button", text: "Retry", onclick: run })
            ]));
        }
    }
    run();
}

export function mount(root, ctx) {
    // Weekly data does not change with the live incident feed, so the automatic refresh has nothing to do here
    if (ctx.param) detailPage(root, ctx.param);
    else listPage(root);
    return { refresh() {}, destroy() {} };
}
