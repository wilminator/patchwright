import { useState } from "react";
import JobsTable from "../components/JobsTable";
import { PageHeader } from "../components/ui";

export default function JobsPage() {
  const [status, setStatus] = useState("");
  return (
    <>
      <PageHeader title="Jobs" />
      <div className="toolbar">
        <select value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          {["queued", "running", "succeeded", "incomplete", "failed", "cancelled"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      </div>
      {/* key resets the pager when the filter changes */}
      <JobsTable key={status} status={status} />
    </>
  );
}
