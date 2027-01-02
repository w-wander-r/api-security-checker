import { useEffect, useState, useRef } from 'react';
import { scanApi } from '../api';
import StatusBadge from './StatusBadge';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_COLOR = {
  critical: 'text-red-600',
  high: 'text-orange-600',
  medium: 'text-yellow-600',
  low: 'text-blue-600',
  info: 'text-gray-600',
};

/**
 * Scan detail view with live polling.
 *
 * GET /api/v1/scans/{id} on mount and every ~3s while status is pending/running.
 * Stops polling on completed/failed or on unmount.
 */
export default function ScanDetail({ scanId, onBack }) {
  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const pollRef = useRef(null);

  function fetchScan() {
    scanApi
      .getScan(scanId)
      .then((data) => {
        setScan(data);
        setError(null);
      })
      .catch((e) => {
        setError(e.message || 'Failed to load scan');
      })
      .finally(() => setLoading(false));
  }

  function startPolling() {
    if (pollRef.current) return;
    pollRef.current = setInterval(() => {
      if (!scan) return;
      const st = String(scan.status).toLowerCase();
      if (st === 'completed' || st === 'failed') {
        stopPolling();
        return;
      }
      fetchScan();
    }, 3000);
  }

  function stopPolling() {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }

  useEffect(() => {
    fetchScan();
    startPolling();
    return () => stopPolling();
  }, [scanId]);

  useEffect(() => {
    if (!scan) return;
    const st = String(scan.status).toLowerCase();
    if (st === 'pending' || st === 'running') {
      startPolling();
    } else {
      stopPolling();
    }
  }, [scan]);
  const vulns = scan?.vulnerabilities || [];
  const counts = SEVERITY_ORDER.reduce(
    (acc, sev) => ({ ...acc, [sev]: vulns.filter((v) => v.severity === sev).length }),
    {}
  );
  const finished = scan?.finished_at
    ? new Date(scan.finished_at).toLocaleString()
    : '—';

  if (loading) return <div className="text-gray-500">Loading scan...</div>;
  if (error) return <div className="text-red-600">{error}</div>;
  if (!scan) return null;

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex items-center gap-3">
        <button
          onClick={onBack}
          className="inline-flex items-center gap-2 text-sm text-gray-600 hover:text-gray-900"
        >
          ← Back to scans
        </button>
      </div>

      <div className="bg-white p-6 rounded-lg shadow border">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div>
            <h1 className="text-xl font-semibold text-gray-900">Scan #{scan.id}</h1>
            <p className="text-sm text-gray-600 truncate max-w-md">{scan.target_url}</p>
          </div>
          <div className="flex gap-2">
            <StatusBadge status={scan.status} />
            {scan.error && (
              <span className="text-xs font-medium text-red-700 bg-red-50 border border-red-100 rounded px-2.5 py-1">
                Error: {scan.error}
              </span>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          <div className="bg-gray-50 p-4 rounded border">
            <p className="text-xs text-gray-500 uppercase">Status</p>
            <p className="text-sm font-semibold text-gray-900 capitalize">{scan.status}</p>
          </div>
          <div className="bg-gray-50 p-4 rounded border">
            <p className="text-xs text-gray-500 uppercase">Endpoints</p>
            <p className="text-sm font-semibold text-gray-900">{scan.endpoints_total}</p>
          </div>
          <div className="bg-gray-50 p-4 rounded border">
            <p className="text-xs text-gray-500 uppercase">Requests sent</p>
            <p className="text-sm font-semibold text-gray-900">{scan.requests_sent}</p>
          </div>
          <div className="bg-gray-50 p-4 rounded border">
            <p className="text-xs text-gray-500 uppercase">Vulnerabilities</p>
            <p className="text-sm font-semibold text-gray-900">{vulns.length}</p>
          </div>
        </div>

        <div className="flex gap-3 mb-4">
          {SEVERITY_ORDER.map((sev) => (
            <div
              key={sev}
              className="px-3 py-1.5 rounded border text-xs font-medium flex items-center gap-1.5"
            >
              <span
                className={`w-2 h-2 rounded-full ${SEVERITY_COLOR[sev] || 'text-gray-400'}`}
              />
              {sev.charAt(0).toUpperCase() + sev.slice(1)}: <span className="font-semibold">{counts[sev]}</span>
            </div>
          ))}
          <button
            onClick={fetchScan}
            className="ml-auto text-sm text-blue-600 hover:text-blue-800 underline"
          >
            Refresh
          </button>
        </div>

        <div className="rounded-lg border overflow-hidden">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-gray-50 border-b text-xs uppercase text-gray-600">
                <th className="px-4 py-3 font-semibold">Endpoint</th>
                <th className="px-4 py-3 font-semibold text-center">Method</th>
                <th className="px-4 py-3 font-semibold">Type</th>
                <th className="px-4 py-3 font-semibold text-center">Severity</th>
                <th className="px-4 py-3 font-semibold text-center">Confidence</th>
                <th className="px-4 py-3 font-semibold">Description</th>
                <th className="px-4 py-3 font-semibold text-right">Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {vulns.length === 0 ? (
                <tr>
                  <td colSpan="7" className="px-4 py-8 text-center text-gray-500">
                    No vulnerabilities found.
                  </td>
                </tr>
              ) : (
                vulns.map((v) => (
                  <tr key={v.id} className="hover:bg-gray-50">
                    <td className="px-4 py-3 text-sm font-medium text-gray-900 truncate max-w-xs">
                      {v.endpoint}
                    </td>
                    <td className="px-4 py-3 text-sm text-center font-mono text-gray-700">
                      {v.method}
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-700 capitalize">{v.vuln_type}</td>
                    <td className="px-4 py-3 text-sm text-center">
                      <StatusBadge severity={v.severity} />
                    </td>
                    <td className="px-4 py-3 text-sm text-center text-gray-600 capitalize">
                      {v.confidence}
                    </td>
                    <td className="px-4 py-3 text-sm text-gray-700">{v.description}</td>
                    <td className="px-4 py-3 text-sm text-right">
                      {v.payload_used ? (
                        <code className="text-xs text-gray-500 break-all">
                          {v.payload_used}
                        </code>
                      ) : (
                        <span className="text-xs text-gray-400">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="mt-4 flex gap-2 text-xs text-gray-500">
          <span>Created: {new Date(scan.created_at).toLocaleString()}</span>
          {scan.finished_at && (
            <>
              <span>•</span>
              <span>Finished: {finished}</span>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

