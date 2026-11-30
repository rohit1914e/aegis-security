/**
 * Runs scheduled scans and ownership re-checks every minute. Use this on a host that can
 * keep a process running; otherwise call POST /api/cron/tick from any scheduler.
 *   npm run worker
 */
import "dotenv/config";
import { tick } from "../src/lib/scheduler";

async function once() {
  try {
    const r = await tick();
    if (JSON.stringify(r).match(/[1-9]/)) console.log(new Date().toISOString(), JSON.stringify(r));
  } catch (e) {
    console.error("tick failed", e);
  }
}

console.log("Aegis worker started");
void once();
setInterval(once, 60_000);
