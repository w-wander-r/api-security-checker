/**
 * Thin fetch wrapper around the scanner backend.
 *
 * Endpoints (see server/app/routers/scans.py):
 *   POST   /api/v1/scans/        -> trigger a scan (202 Accepted)
 *   GET    /api/v1/scans/        -> list recent scans
 *   GET    /api/v1/scans/{id}    -> get one scan with vulnerabilities
 *
 * Request/response shapes mirror server/app/schemas/scan.py:
 *   ScanCreate:  { target_url, spec_url?, spec?, auth_headers?, second_auth_headers?, allow_writes? }
 *   ScanOut:     { id, target_url, status, error?, endpoints_total, requests_sent,
 *                  created_at, finished_at?, vulnerabilities: VulnerabilityOut[] }
 *   VulnerabilityOut: { endpoint, method, vuln_type, severity, confidence,
 *                       payload_used?, description? }
 */

const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8000';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...options,
  });

  let data;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await res.json();
  } else {
    data = await res.text();
  }

  if (!res.ok) {
    const message =
      data && typeof data === 'object' && data.detail
        ? data.detail
        : data && typeof data === 'object'
          ? JSON.stringify(data)
          : data || res.statusText;
    const err = new Error(message);
    err.status = res.status;
    err.data = data;
    throw err;
  }

  return data;
}

export const scanApi = {
  /** Trigger a new scan. Returns the created ScanOut (status "pending"). */
  createScan(body) {
    return request('/api/v1/scans/', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  /** List the most recent scans. */
  listScans() {
    return request('/api/v1/scans/');
  },

  /** Get a single scan with its vulnerabilities. */
  getScan(id) {
    return request(`/api/v1/scans/${id}`);
  },
};

export { API_BASE };
