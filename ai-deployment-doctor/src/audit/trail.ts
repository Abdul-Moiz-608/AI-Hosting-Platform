import { redactSecrets } from "../context/builder.js";
import type { DoctorAuditEvent, DoctorRequestLike, DoctorStatus, Owner } from "../types.js";

export class AuditTrail {
  readonly events: DoctorAuditEvent[] = [];
  constructor(private readonly request: DoctorRequestLike) {}

  record(type: string, state: DoctorStatus | string, fields: Omit<DoctorAuditEvent, "type" | "deploymentJobId" | "timestamp" | "state"> = {}): void {
    const event: DoctorAuditEvent = {
      type, deploymentJobId: this.request.deploymentJobId, serverId: this.request.serverId ?? null,
      timestamp: new Date().toISOString(), state, ...fields,
    };
    this.events.push(redactSecrets(event) as DoctorAuditEvent);
  }

  status(state: DoctorStatus, detail?: string): void {
    this.record(`doctor.${state.toLowerCase()}`, state, { data: detail ? { detail } : undefined });
  }
}
