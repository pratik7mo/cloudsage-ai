export default function App() {
  return (
    <main className="container">
      <header className="header">
        <h1>CloudSage AI</h1>
        <p>AWS Cloud Monitoring &amp; Diagnostics Dashboard (Native Setup)</p>
      </header>
      <section className="card">
        <h2>Project Status</h2>
        <p>
          Frontend scaffold is ready. Connect it to the FastAPI backend at{" "}
          <code>http://localhost:8080/api/health</code>.
        </p>
      </section>
    </main>
  );
}
