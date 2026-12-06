// Settings: system health, from GET /system/health (alarms, dead-letter queue, pipeline errors, Parquet compaction).
// Each card is independent: a section the API could not read arrives as { error } and shows "Unavailable".

import { el, relTime, fullDate, plural, fmtNum } from "../dom.js";
import { panel, pageHead } from "./ui.js";
import * as data from "../data.js";

// Days the Parquet copy may lag behind yesterday before the card warns
const COMPACTION_WARN_DAYS = 2;

// "baseline_updater" -> "Baseline updater"
const label = (name) => { const text = name.replace(/_/g, " "); return text.charAt(0).toUpperCase() + text.slice(1); };
const failed = (section) => !section || section.error;
const unavailable = () => el("div", { class: "empty", text: "Unavailable" });

function stat(label, value, level, hint) {
    return el("div", { class: "hl-row" }, [
        el("div", { class: "hl-main" }, [el("span", { class: "hl-label", text: label }), hint ? el("small", { text: hint }) : null]),
        el("span", { class: "hl-value" + (level ? " " + level : ""), text: value })
    ]);
}

function alarmsBody(section) {
    if (failed(section)) return unavailable();
    const { counts, alarms } = section;
    const total = alarms.length;
    const firing = alarms.filter((a) => a.state === "ALARM");
    if (!total) return el("p", { class: "hl-calm", text: "No alarms found" });

    const pills = el("div", { class: "hl-pills" }, [
        el("span", { class: "pill ok", text: counts.OK + " OK" }),
        el("span", { class: "pill" + (counts.ALARM > 0 ? " bad" : ""), text: counts.ALARM + " in alarm" }),
        el("span", { class: "pill" + (counts.INSUFFICIENT_DATA > 0 ? " warn" : ""), text: counts.INSUFFICIENT_DATA + " no data" })
    ]);
    if (!firing.length) {
        const calm = counts.INSUFFICIENT_DATA === 0 ? "All " + plural(total, "alarm") + " OK" : "No alarm is firing";
        return el("div", { class: "hl-list" }, [pills, el("p", { class: "hl-calm", text: calm })]);
    }
    return el("div", { class: "hl-list" }, [
        pills,
        ...firing.map((a) => el("div", { class: "hl-alarm" }, [
            el("div", { class: "hl-alarm-head" }, [el("b", { text: a.name }), el("small", { text: relTime(a.updatedAt) })]),
            el("p", { text: a.reason })
        ]))
    ]);
}

function pipelineBody(health) {
    const { dlq, pipelineErrors24h: errors } = health;
    const rows = [];
    if (failed(dlq)) {
        rows.push(stat("Dead-letter queue", "Unavailable", "muted"));
    } else {
        rows.push(stat("Dead-letter queue", plural(dlq.messages, "message"), dlq.messages > 0 ? "bad" : "", dlq.messages > 0 ? "Events that failed every retry" : null));
    }
    rows.push(el("p", { class: "hl-head", text: "Errors in the last 24 hours" }));
    if (failed(errors)) rows.push(unavailable());
    else Object.entries(errors).forEach(([name, count]) => rows.push(stat(label(name), fmtNum(count), count > 0 ? "bad" : "")));
    return el("div", { class: "hl-list" }, rows);
}

function analyticsBody(section) {
    if (failed(section)) return unavailable();
    if (!section.watermark) return el("p", { class: "hl-calm", text: "Nothing compacted to Parquet yet" });
    const late = section.daysBehind > COMPACTION_WARN_DAYS;
    return el("div", { class: "hl-list" }, [
        stat("Parquet compacted through", section.watermark, ""),
        stat("Days behind", String(section.daysBehind), late ? "warn" : "", late ? "Queries read more JSON, so they are slower and cost more" : null)
    ]);
}

export function mount(root) {
    const alarms = panel({ title: "Alarms", sub: "CloudWatch alarms of this stack", className: "top", expandable: false, minHeight: 160 });
    const pipeline = panel({ title: "Pipeline", sub: "Dead-letter queue and caught errors", className: "top", expandable: false, minHeight: 160 });
    const analytics = panel({ title: "Analytics", sub: "Daily Parquet compaction", className: "top", expandable: false, minHeight: 160 });
    const updated = el("p", { class: "sub hl-updated" });

    root.append(
        pageHead("Settings", "System health"),
        el("div", { class: "grid-3" }, [alarms.root, pipeline.root, analytics.root]),
        updated,
        el("p", { class: "sub" }, [
            "The status of an incident is changed from the page of each incident. ",
            el("a", { href: "#/incidents", text: "Go to Incidents" })
        ])
    );

    const cards = [alarms, pipeline, analytics];
    let run = 0;
    async function refresh(soft = false) {
        const mine = ++run;
        if (!soft) cards.forEach((p) => p.loading());
        try {
            const health = await data.systemHealth();
            if (mine !== run) return;
            alarms.show(alarmsBody(health.alarms));
            pipeline.show(pipelineBody(health));
            analytics.show(analyticsBody(health.compaction));
            updated.textContent = "Updated " + fullDate(health.generatedAt) + ". The API keeps this answer for up to a minute.";
        } catch (err) {
            if (mine !== run || soft) return;
            cards.forEach((p) => p.error(err, () => refresh()));
        }
    }

    refresh();
    return { refresh: (soft) => refresh(soft === true), destroy() { run++; } };
}
