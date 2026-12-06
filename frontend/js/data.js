// Data layer: one place that knows the endpoints, and a memo keyed by the data version
// (lastIncidentAt). Switching tabs or time ranges is instant, and nothing is fetched again
// until the API reports a new incident, which matches how the API caches on its side.

import { api } from "./api.js";
import { SEVERITIES, dayKey, userShort } from "./dom.js";

export const version = { current: null };

// The Athena reports accept up to this many days. "Total" in the interface (0 days) asks for this much from them
// and shows the exact all-time figures where the API has them (/stats). Raise it if the API allows more days.
export const API_MAX_DAYS = 90;
export const apiDays = (days) => (days > 0 ? Math.min(days, API_MAX_DAYS) : API_MAX_DAYS);
const memo = new Map();

export function clearMemo() {
    memo.clear();
}

function memoized(key, loader) {
    const hit = memo.get(key);
    if (hit && hit.version === version.current) return hit.promise;
    const promise = loader().catch((err) => {
        memo.delete(key);
        throw err;
    });
    memo.set(key, { version: version.current, promise });
    return promise;
}

// The day series always covers the last `n` UTC days, with zeros where nothing happened
function fillDays(rows, n) {
    const byDay = new Map(rows.map((r) => [r.day, r]));
    const out = [];
    const today = Date.now();
    for (let i = n - 1; i >= 0; i--) {
        const day = dayKey(today - i * 86400000);
        const row = byDay.get(day) || {};
        const item = { day, total: 0 };
        SEVERITIES.forEach((s) => {
            item[s] = Number(row[s] || 0);
            item.total += item[s];
        });
        out.push(item);
    }
    return out;
}

// One 90-day call feeds the KPIs, their trend against the previous period, and the chart for 7/30/90 days
export const trend = () => memoized("trend", async () => {
    const res = await api("/analytics/severity-trend?days=90");
    return { days: fillDays(res.data, 90), generatedAt: res.generatedAt, cached: res.cached };
});

export const mitre = (days) => memoized("mitre" + apiDays(days), () => api("/analytics/mitre-techniques?days=" + apiDays(days)));
export const topIps = (days) => memoized("ips" + apiDays(days), () => api("/analytics/top-ips?days=" + apiDays(days)));
export const scores = (days) => memoized("scores" + apiDays(days), () => api("/analytics/score-distribution?days=" + apiDays(days)));
export const latest = (limit) => memoized("latest" + limit, () => api("/incidents?limit=" + limit));
// The statistics that the four reports do not cover (activity by hour, tactics, users, mitigation, duration)
// are computed in the browser from the most recent incidents of the range: up to 6 pages of 100, fetched
// one after another and memoized by data version like everything else
const SAMPLE_PAGE = 100;
const SAMPLE_PAGES = 6;

export const sample = (days) => memoized("sample" + days, async () => {
    const from = days > 0 ? Math.floor(Date.now() / 1000) - days * 86400 : 0;
    let items = [];
    let cursor = null;
    for (let page = 0; page < SAMPLE_PAGES; page++) {
        const params = new URLSearchParams({ limit: String(SAMPLE_PAGE), from: String(from) });
        if (cursor) params.set("cursor", cursor);
        const res = await incidents(params);
        items = items.concat(res.items);
        cursor = res.nextCursor;
        if (!cursor) break;
    }
    return { items, truncated: Boolean(cursor), days };
});

// Everything one address or one IAM user did: the API filters by prefix (ip) or by substring (user), so the exact
// match is checked here. Pages are followed up to a limit so a very busy entity does not hang the page
const ENTITY_PAGES = 8;
export const entity = (kind, value) => memoized("entity:" + kind + ":" + value, async () => {
    const items = [];
    let cursor = null;
    let pages = 0;
    do {
        const params = new URLSearchParams({ limit: "100" });
        params.set(kind === "ip" ? "ip" : "user", value);
        if (cursor) params.set("cursor", cursor);
        const res = await incidents(params);
        res.items.forEach((i) => { if (kind === "ip" ? i.sourceIPAddress === value : userShort(i.userIdentity) === value) items.push(i); });
        cursor = res.nextCursor;
        pages++;
    } while (cursor && pages < ENTITY_PAGES);
    return { items, truncated: Boolean(cursor) };
});

export const health = () => api("/health", { auth: false });
export const stats = () => api("/stats");
// Not memoized: it does not depend on the incidents, and the API already keeps it for a minute
export const systemHealth = () => api("/system/health");

export function incidents(params) {
    return api("/incidents?" + params.toString());
}

export function incident(severity, timestamp) {
    return api("/incidents/" + encodeURIComponent(severity) + "/" + encodeURIComponent(timestamp));
}

// Admin only on the server (403 for a viewer). The status of an incident is operational data: nothing here
// changes the analytics, so the memo is left alone
export function setStatus(severity, timestamp, status, note) {
    const body = { status };
    if (note) body.note = note;
    return api("/incidents/" + encodeURIComponent(severity) + "/" + encodeURIComponent(timestamp) + "/status", { method: "POST", body });
}

// Weekly reports. Not memoized: they change once a week, and the download link of one expires after 5 minutes
export const reports = () => api("/reports");
export const report = (date) => api("/reports/" + encodeURIComponent(date));

// Totals per severity for the last `n` days and for the `n` days before them (only when the 90 days cover both)
export function summarize(days90, requested) {
    const n = requested > 0 ? requested : days90.length;
    const sum = (rows) => rows.reduce((acc, r) => {
        SEVERITIES.forEach((s) => { acc[s] += r[s]; });
        acc.total += r.total;
        return acc;
    }, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 });
    const current = days90.slice(-n);
    const previous = requested > 0 && n * 2 <= days90.length ? days90.slice(-2 * n, -n) : null;
    return { rows: current, now: sum(current), before: previous ? sum(previous) : null };
}
