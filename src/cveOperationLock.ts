import * as fs from "fs";
import * as path from "path";
import { randomUUID } from "crypto";

/** A shared, non-expiring lock: a slow download must never lose ownership. */
export function acquireCveOperationLock(storage: string): () => void {
	fs.mkdirSync(storage, { recursive: true });
	const lock = path.join(storage, "cve-operation.lock");
	const candidate = fs.mkdtempSync(path.join(storage, "cve-lock-"));
	const owner = `${process.pid}-${randomUUID()}.json`;
	try {
		fs.writeFileSync(path.join(candidate, owner), JSON.stringify({ pid: process.pid }));
		for (let attempt = 0; attempt < 3; attempt++) {
			try {
				// Publish a fully initialized, nonempty directory atomically.
				fs.renameSync(candidate, lock);
				return () => {
					fs.unlinkSync(path.join(lock, owner));
					fs.rmdirSync(lock);
				};
			} catch (err) {
				if (!fs.existsSync(lock)) { throw err; }
			}
			try {
				const files = fs.readdirSync(lock);
				if (files.length !== 1) { break; }
				const ownerPath = path.join(lock, files[0]);
				const record = JSON.parse(fs.readFileSync(ownerPath, "utf8")) as { pid: number };
				if (!Number.isSafeInteger(record.pid) || record.pid <= 0) { break; }
				try { process.kill(record.pid, 0); break; }
				catch (err) { if ((err as NodeJS.ErrnoException).code !== "ESRCH") { break; } }
				// Only the contender that removes this exact owner may remove its directory.
				fs.unlinkSync(ownerPath);
				fs.rmdirSync(lock);
			} catch { break; }
		}
		throw new Error("A CVE database update is already running in another VS Code window. Wait for it to finish, then try again.");
	} finally {
		fs.rmSync(candidate, { recursive: true, force: true });
	}
}
