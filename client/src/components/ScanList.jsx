import { useEffect, useState } from 'react';
import { scanApi } from '../api';
import StatusBadge from './StatusBadge';

/**
 * List of recent scans.
 *
 * GET /api/v1/scans/ on mount. Each row links to a scan detail view via onSelect(scan).
 */
export default function ScanList({ onSelect }) {
  const [scans, setScans] = useState([]);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    scanApi
      .listScans()
      .then((data) => {
        if (!cancelled) setScans(data);
      })
      .catch((e) => {
        if (!cancelled) setError(e.message || 'Failed to load scans');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) return <div className="text-gray-500">Loading scans...</div>;
  if (error) return <div className="text-red-600">{error}</div>;
  if (scans.length === 0) {
    return (
      <div className="text-center py-12 text-gray-500">
        No scans yet. <span className="font-medium">Start one</span> from the new-scan page.
      </div>
    );
  }

  return (
    <div className="bg-white rounded-lg shadow border overflow-hidden">
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="bg-gray-50 border-b text-xs uppercase text-gray-600">
            <th className="px-4 py-3 font-semibold">ID</th>
            <th className="px-4 py-3 font-semibold">Target URL</th>
            <th className="px-4 py-3 font-semibold">Status</th>
            <th className="px-4 py-3 font-semibold text-right">Endpoints</th>
            <th className="px-4 py-3 font-semibold text-right">Requests</th>
            <th className="px-4 py-3 font-semibold text-right">Vulns</th>
            <th className="px-4 py-3 font-semibold">Created</th>
            <th className="px-4 py-3 font-semibold"></th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {scans.map((scan) => (
            <tr
              key={scan.id}
              className="hover:bg-gray-50 cursor-pointer group"
              onClick={() => onSelect(scan)}
            >
              <td className="px-4 py-3 text-sm font-medium text-gray-900">
                #{scan.id}
              </td>
              <td className="px-4 py-3 text-sm text-gray-700 truncate max-w-xs">
                {scan.target_url}
              </td>
              <td className="px-4 py-3 text-sm">
                <StatusBadge status={scan.status} />
              </td>
              <td className="px-4 py-3 text-sm text-right text-gray-700">
                {scan.endpoints_total}
              </td>
              <td className="px-4 py-3 text-sm text-right text-gray-700">
                {scan.requests_sent}
              </td>
              <td className="px-4 py-3 text-sm text-right font-semibold text-gray-900">
                {scan.vulnerabilities?.length ?? 0}
              </td>
              <td className="px-4 py-3 text-sm text-gray-500">
                {new Date(scan.created_at).toLocaleString()}
              </td>
              <td className="px-4 py-3 text-right">
                <StatusBadge status={scan.status} className="hidden" />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
