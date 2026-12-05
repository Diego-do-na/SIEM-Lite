import { getToken, clearSession } from "./auth.js";

export class ApiError extends Error {
    constructor(message, status) {
        super(message);
        this.status = status;
    }
}

let mock = null;
let onSignedOut = () => {};

export const setSignedOutHandler = (fn) => { onSignedOut = fn; };
export const isMock = () => mock !== null;

// Demo mode: the same calls are answered from generated data, no AWS needed
export async function enableMock(mode) {
    mock = await import("./mock.js");
    mock.configure(mode);
}

// method and body (a plain object, sent as JSON) are only used by the status change, the one write
export async function api(path, { auth = true, method = "GET", body } = {}) {
    if (mock) return mock.handle(path, { method, body });

    const headers = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (auth) {
        const token = await getToken();
        if (!token) {
            onSignedOut("expired");
            throw new ApiError("Not signed in", 401);
        }
        headers.Authorization = "Bearer " + token;
    }
    const res = await fetch(window.SIEM_CONFIG.apiUrl + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (res.status === 401) {
        clearSession();
        onSignedOut("expired");
        throw new ApiError("Session expired", 401);
    }
    const reply = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(reply.error || "Request failed (" + res.status + ")", res.status);
    return reply;
}
