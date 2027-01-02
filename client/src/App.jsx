import ScanDetail from "./components/ScanDetail";
import ScanForm from "./components/ScanForm";
import ScanList from "./components/ScanList";
import StatusBadge from "./components/StatusBadge";

function App() {
  return (
    <div>
      <ScanForm/>
      <ScanList/>
      <StatusBadge/>
      <ScanDetail/>
    </div>
  )
}

export default App;