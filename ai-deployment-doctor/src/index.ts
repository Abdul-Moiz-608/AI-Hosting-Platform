import { existsSync, readFileSync } from "node:fs";
import { createDoctorServer } from "./integration/http.js";

function loadLocalEnv(): void {
  const path = ".env";
  if (!existsSync(path)) return;
  for (const rawLine of readFileSync(path, "utf8").split(/\r?\n/)) {
    // Repair glued lines from older start scripts appending to a .env
    // without a trailing newline, e.g.
    // GROQ_MODEL=openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010
    // Model names/URLs never contain KEY=, so split before the glued key.
    const line = rawLine.replace(/(\S)([A-Z][A-Z0-9_]{2,}=)/g, "$1\n$2");
    for (const part of line.split("\n")) {
      const match = part.match(/^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*)\s*$/);
      if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, "");
    }
  }
}

loadLocalEnv();
const host = process.env.DOCTOR_HOST ?? "127.0.0.1";
const port = Number(process.env.DOCTOR_PORT ?? 8010);
createDoctorServer().listen(port, host, () => console.log(`AI Deployment Doctor listening on http://${host}:${port}`));
