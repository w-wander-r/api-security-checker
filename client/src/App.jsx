import { useState } from 'react';
import ScanForm from './components/ScanForm';
import ScanList from './components/ScanList';
import ScanDetail from './components/ScanDetail';

export default function App() {
  const [scanId, setScanId] = useState(null);
  const open = (scan) => setScanId(scan.id);

  if (scanId !== null) {
    return <ScanDetail scanId={scanId} onBack={() => setScanId(null)} />;
  }
  return (
    <div className="p-6 space-y-6">
      <ScanForm onCreate={open} />
      <ScanList onSelect={open} />
    </div>
  );
}