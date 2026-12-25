import { existsSync, readFileSync } from "node:fs";
import { createDoctorServer } from "./integration/http.js";

function loadLocalEnv(): void {
  const path = ".env";
  if (!existsSync(path)) return;
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*)\s*$/);
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, "");
  }
}

loadLocalEnv();
const host = process.env.DOCTOR_HOST ?? "127.0.0.1";
const port = Number(process.env.DOCTOR_PORT ?? 8010);
createDoctorServer().listen(port, host, () => console.log(`AI Deployment Doctor listening on http://${host}:${port}`));
