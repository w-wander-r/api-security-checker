import { useState } from 'react';
import { scanApi } from '../api';

/**
 * Form to trigger a new scanner scan.
 *
 * Calls POST /api/v1/scans/ and invokes onCreate with the returned scan so the
 * parent can navigate to the scan detail view.
 *
 * Fields mirror server/app/schemas/scan.py (ScanCreate):
 *   target_url (required), spec_url?, spec?, auth_headers?, second_auth_headers?,
 *   allow_writes?
 */
export default function ScanForm({ onCreate }) {
  const [form, setForm] = useState({
    target_url: '',
    spec_url: '',
    allow_writes: false,
    auth_headers: '{}',
    second_auth_headers: '{}',
  });
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  function parseHeaders(raw) {
    if (!raw || !raw.trim()) return {};
    try {
      const parsed = JSON.parse(raw);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Headers must be a JSON object');
      }
      return parsed;
    } catch (e) {
      throw new Error(`Invalid JSON headers: ${e.message}`);
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);

    let authHeaders, secondAuthHeaders;
    try {
      authHeaders = parseHeaders(form.auth_headers);
      secondAuthHeaders = parseHeaders(form.second_auth_headers);
    } catch (e) {
      setError(e.message);
      return;
    }

    const payload = {
      target_url: form.target_url.trim(),
      spec_url: form.spec_url.trim() || undefined,
      auth_headers: authHeaders,
      second_auth_headers: secondAuthHeaders,
      allow_writes: form.allow_writes,
    };

    setSubmitting(true);
    try {
      const scan = await scanApi.createScan(payload);
      onCreate(scan);
    } catch (e) {
      setError(
        e.status === 400
          ? e.message
          : 'Failed to start scan. Is the backend running?'
      );
    } finally {
      setSubmitting(false);
    }
  }
  return (
    <div className="max-w-2xl mx-auto space-y-4">
      <div className="bg-white p-6 rounded-lg shadow border">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">New scan</h2>
        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Target API URL <span className="text-red-600">*</span>
            </label>
            <input
              type="url"
              required
              className="w-full border rounded px-3 py-2 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none"
              placeholder="https://api.example.com"
              value={form.target_url}
              onChange={(e) => setForm({ ...form, target_url: e.target.value })}
            />
            <p className="text-xs text-gray-500 mt-1">
              Base URL of the API to scan. Must be in the backend's SCAN_ALLOWED_HOSTS.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-1">
                OpenAPI spec URL (optional)
              </label>
              <input
                type="url"
                className="w-full border rounded px-3 py-2 focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none"
                placeholder="https://api.example.com/openapi.json"
                value={form.spec_url}
                onChange={(e) => setForm({ ...form, spec_url: e.target.value })}
              />
              <p className="text-xs text-gray-500 mt-1">
                If omitted, the scanner discovers the spec at common paths.
              </p>
            </div>

            <div className="flex items-end">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  className="rounded text-blue-600 focus:ring-blue-500"
                  checked={form.allow_writes}
                  onChange={(e) =>
                    setForm({ ...form, allow_writes: e.target.checked })
                  }
                />
                Allow write operations (POST/PUT/PATCH)
              </label>
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Auth headers (user A) — JSON object (optional)
            </label>
            <textarea
              className="w-full border rounded px-3 py-2 font-mono text-sm focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none"
              rows="3"
              placeholder='{"Authorization": "Bearer ..."}'
              value={form.auth_headers}
              onChange={(e) => setForm({ ...form, auth_headers: e.target.value })}
            />
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Second auth headers (user B) — JSON object (optional, for IDOR)
            </label>
            <textarea
              className="w-full border rounded px-3 py-2 font-mono text-sm focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none"
              rows="3"
              placeholder='{"Authorization": "Bearer userB..."}'
              value={form.second_auth_headers}
              onChange={(e) => setForm({ ...form, second_auth_headers: e.target.value })}
            />
            <p className="text-xs text-gray-500 mt-1">
              A second authenticated user, used to test IDOR (ownership) issues.
            </p>
          </div>

          {error && (
            <p className="text-sm text-red-600 bg-red-50 border border-red-100 rounded px-3 py-2">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full md:w-auto bg-blue-600 hover:bg-blue-700 disabled:opacity-60 disabled:cursor-not-allowed text-white font-medium py-2 px-6 rounded transition"
          >
            {submitting ? 'Starting scan...' : 'Start scan'}
          </button>
        </form>
      </div>
    </div>
  );
}

