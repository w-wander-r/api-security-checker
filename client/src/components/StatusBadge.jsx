/**
 * Color-coded chip for scan status and vulnerability severity.
 *
 * status:  'pending' | 'running' | 'completed' | 'failed'
 * severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
 */
export default function StatusBadge({ status, severity }) {
  const value = status || severity || '';
  const lower = String(value).toLowerCase();

  const variants = {
    pending: 'bg-blue-100 text-blue-800 border-blue-200',
    running: 'bg-purple-100 text-purple-800 border-purple-200 animate-pulse',
    completed: 'bg-green-100 text-green-800 border-green-200',
    failed: 'bg-red-100 text-red-800 border-red-200',
    critical: 'bg-red-100 text-red-800 border-red-200',
    high: 'bg-orange-100 text-orange-800 border-orange-200',
    medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
    low: 'bg-blue-100 text-blue-800 border-blue-200',
    info: 'bg-gray-100 text-gray-800 border-gray-200',
  };

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold leading-tight uppercase ${
        variants[lower] || variants.info
      }`}
    >
      {String(value).charAt(0).toUpperCase() + String(value).slice(1)}
    </span>
  );
}
