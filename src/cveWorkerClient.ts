import * as fs from "fs";
import * as path from "path";
import { Worker } from "worker_threads";
import type * as vscode from "vscode";
import type { CveProgressEvent } from "./cveDatabase";

type Complete = Extract<CveProgressEvent, { event: "complete" }>;

export function runBaselineWorker(
	storagePath: string,
	onProgress: (event: CveProgressEvent) => void,
	token?: vscode.CancellationToken,
): Promise<Complete | undefined> {
	return new Promise((resolve, reject) => {
		const worker = new Worker(path.join(__dirname, "cveWorker.js"), { workerData: { storagePath } });
		let complete: Complete | undefined;
		let failure: Error | undefined;
		let cancelled = false;
		const cancel = () => {
			cancelled = true;
			// Terminating interrupts network requests, decompression and synchronous SQLite work.
			void worker.terminate();
		};
		const subscription = token?.onCancellationRequested(cancel);
		worker.on("message", (event: CveProgressEvent) => {
			if (cancelled) { return; }
			if (event.event === "complete") { complete = event; }
			else if (event.event === "error") {
			failure = new Error(event.message);
			if (event.details) { failure.stack += `\nWorker details:\n${event.details}`; }
		}
			else { onProgress(event); }
		});
		worker.on("error", (err) => { failure = err; });
		worker.on("exit", (code) => {
			subscription?.dispose();
			if (cancelled) { resolve(undefined); }
			else if (failure) { reject(failure); }
			else if (code !== 0 || !complete) { reject(new Error(`Baseline worker exited before completion (code ${code})`)); }
			else { resolve(complete); }
		});
		if (token?.isCancellationRequested) { cancel(); }
	});
}

/** Keep rollback copies until both the database and its metadata have been replaced. */
export function replaceBaseline(staging: string, dbPath: string): void {
	const targets = [dbPath, dbPath + ".meta.json"];
	const sources = [path.join(staging, "cve.db"), path.join(staging, "cve.db.meta.json")];
	const existed = targets.map((target) => fs.existsSync(target));
	for (let i = 0; i < targets.length; i++) {
		if (existed[i]) { fs.copyFileSync(targets[i], path.join(staging, `backup-${i}`)); }
	}
	let replaced = 0;
	try {
		for (let i = 0; i < targets.length; i++) {
			fs.renameSync(sources[i], targets[i]);
			replaced++;
		}
	} catch (err) {
		for (let i = replaced - 1; i >= 0; i--) {
			if (existed[i]) { fs.copyFileSync(path.join(staging, `backup-${i}`), targets[i]); }
			else { fs.rmSync(targets[i], { force: true }); }
		}
		throw err;
	}
}
