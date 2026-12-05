// Check the anonymous endpoint from outside Render. Do not submit a visitor's URL.
export default {
  async scheduled() {
    const start = Date.now();
    const result = { status: null, ready: false, n8nReady: false };
    try {
      const response = await fetch("https://site-signal-127.onrender.com/health", {
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(15000),
      });
      result.status = response.status;
      const health = await response.json();
      result.ready = response.ok && health.ready === true && health.workflowId === "SiteSignalReview21";
      result.n8nReady = health.n8nReady === true;
      if (!result.ready) throw new Error("Diagnosis unavailable");
    } finally {
      result.elapsedMs = Date.now() - start;
      if (!result.ready) console.error(result);
      else if (!result.n8nReady || result.elapsedMs > 3000) console.warn(result);
      else console.log(result);
    }
  },
};
