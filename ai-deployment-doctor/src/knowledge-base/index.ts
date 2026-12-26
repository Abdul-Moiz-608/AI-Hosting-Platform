import { failureSignature } from "../context/builder.js";
import type { FailureClassification } from "../types.js";
import { lookupRunbook } from "./runbooks.js";
function diagnosticText(failure:unknown):string{
 if(typeof failure==="string")return failure;
 try{
  const s=JSON.stringify(failure??"")??"";
  return s.replace(/Documented rollback:[\s\S]*$/i,"").slice(0,20000);
 }catch{return String(failure);}
}
export interface KnownIssue{category:string;signature:string;remediationId:string;owner:"LAUNCHFORGE"|"INFRA"|"USER";safe:boolean;reason:string;classification:FailureClassification;runbookId?:string;}
const rules:Array<{category:string;pattern:RegExp;remediationId:string;owner:KnownIssue["owner"];safe:boolean;reason:string;classification:FailureClassification}>=[
 {category:"port conflict",pattern:/address already in use|port.*(?:busy|occupied|bound|allocated)|bind.*(?:fail|error)/i,remediationId:"COLLECT_PORT_HEALTH_EVIDENCE",owner:"INFRA",safe:true,reason:"Fresh evidence must prove the conflicting reservation/process is stale and deployment-owned before release.",classification:"PORT_CONFLICT"},
 {category:"process conflict",pattern:/process already running|stale process|zombie|orphan process/i,remediationId:"REMOVE_STALE_PROCESS",owner:"INFRA",safe:true,reason:"Remove only a process proven to belong to this stale deployment.",classification:"PROCESS_CONFLICT"},
 {category:"missing runtime",pattern:/(?:command|executable|runtime).*(?:not found|missing)/i,remediationId:"VERIFY_RUNTIME_REQUIREMENT",owner:"INFRA",safe:false,reason:"Validate runtime availability before any mutation.",classification:"RUNTIME"},
 {category:"runtime version",pattern:/unsupported runtime|version.*(?:old|unsupported)/i,remediationId:"VERIFY_RUNTIME_VERSION",owner:"INFRA",safe:false,reason:"Validate the runtime requirement against server capabilities.",classification:"RUNTIME"},
 {category:"reverse proxy failure",pattern:/nginx.*upstream|upstream.*(?:refused|unavailable)|\b(?:502|503)\b/i,remediationId:"RELOAD_REVERSE_PROXY",owner:"INFRA",safe:true,reason:"Reload only after proxy configuration and backend health are validated.",classification:"REVERSE_PROXY_FAILURE"},
 {category:"docker failure",pattern:/docker.*(?:unhealthy|stopped|exited)|container.*(?:unhealthy|stopped|exited)/i,remediationId:"RESTART_OWNED_CONTAINER",owner:"INFRA",safe:true,reason:"Restart only the deployment-owned container after ownership checks.",classification:"DOCKER"},
 {category:"volume failure",pattern:/volume.*(?:mount|failed)|mount.*failed|cannot mount/i,remediationId:"REPAIR_VOLUME_MOUNT",owner:"INFRA",safe:true,reason:"Repair only deployment-owned volume state after mount evidence is collected.",classification:"VOLUME_FAILURE"},
 {category:"stale deployment",pattern:/stale release|old symlink|previous release|stale deployment/i,remediationId:"REPAIR_RELEASE_SYMLINK",owner:"LAUNCHFORGE",safe:true,reason:"Repair only the release pointer belonging to this deployment.",classification:"STALE_DEPLOYMENT"},
 {category:"orchestration failure",pattern:/orchestrator|step failed|pipeline.*error/i,remediationId:"REFRESH_DEPLOYMENT_STATE",owner:"LAUNCHFORGE",safe:true,reason:"Reconcile deployment state before retrying a failed step.",classification:"DEPLOYMENT_ORCHESTRATION_FAILURE"},
 {category:"invalid ExecStart",pattern:/execstart.*empty|empty.*execstart/i,remediationId:"REVIEW_EXEC_START",owner:"LAUNCHFORGE",safe:true,reason:"The generated unit has an empty ExecStart.",classification:"SYSTEMD"},
 {category:"environment configuration issue",pattern:/missing required environment|environment variable.*missing|env.*(?:missing|not set|undefined)/i,remediationId:"REVIEW_ENVIRONMENT_PRESENCE",owner:"USER",safe:true,reason:"Missing environment variable must be configured by the application owner.",classification:"USER_CONFIG"},
];
export function lookupKnownFailure(failure:unknown):KnownIssue|undefined{const text=diagnosticText(failure);const rule=rules.find(x=>x.pattern.test(text));const runbook=lookupRunbook(text);if(rule)return{...rule,signature:failureSignature(text),runbookId:runbook?.id};if(runbook)return{category:runbook.id,signature:failureSignature(text),remediationId:runbook.safeActions[0]??"COLLECT_STARTUP_EVIDENCE",owner:"INFRA",safe:false,reason:"Runbook requires fresh evidence before mutation.",classification:runbook.classification,runbookId:runbook.id};return undefined;}
export function normalizeFailure(failure:unknown):string{try{return String(typeof failure==="string"?failure:JSON.stringify(failure??"" )).toLowerCase().replace(/\s+/g," ").trim().slice(0,8000);}catch{return String(failure).toLowerCase().slice(0,8000);}}
