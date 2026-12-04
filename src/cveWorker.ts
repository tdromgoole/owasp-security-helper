import { parentPort, workerData } from "worker_threads";
import { buildBaseline } from "./cveDatabase";

void buildBaseline(workerData.storagePath, (event) => parentPort!.postMessage(event)).catch((err) => {
	parentPort!.postMessage({ event: "error", message: `Baseline worker failed: ${String(err)}`, details: err instanceof Error ? err.stack : String(err) });
	process.exitCode = 1;
});
