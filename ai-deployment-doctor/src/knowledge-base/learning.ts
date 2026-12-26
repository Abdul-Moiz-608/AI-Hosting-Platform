// @ts-ignore Node.js type declarations may be unavailable in the host project.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
// @ts-ignore Node.js type declarations may be unavailable in the host project.
import { dirname } from "node:path";
import { normalizeFailure } from "./index.js";
import { redactSecrets } from "../context/builder.js";
import type { DoctorOutcome, EvidenceBundle, Owner, ValidationResult } from "../types.js";
export interface LearnedCase{failureSignature:string;rootCause:string;owner:Owner|string;confidence:number;remediationId:string;evidenceSummary:string[];verificationResult:string;successCount:number;failureCount:number;trusted:boolean;updatedAt?:string;}
export class KnowledgeBase{
 private readonly cases=new Map<string,LearnedCase>();
 constructor(private readonly storagePath: string =((globalThis as {process?:{env?:Record<string,string|undefined>}}).process?.env?.DOCTOR_KB_PATH??"data/doctor-kb.json")){try{if(this.storagePath!==":memory:"&&existsSync(this.storagePath)){const x=JSON.parse(readFileSync(this.storagePath,"utf8"));if(Array.isArray(x))for(const item of x)if(item?.failureSignature)this.cases.set(String(item.failureSignature),item as LearnedCase);}}catch{}}
 record(input:{failureSignature:string;rootCause:string;owner:Owner|string;confidence:number;remediationId:string;evidence?:EvidenceBundle[];verification?:ValidationResult;outcome:DoctorOutcome}):LearnedCase{
  const key=normalizeFailure(input.failureSignature).slice(0,512);const prev=this.cases.get(key);const ok=input.outcome==="SUCCESS";const item:LearnedCase={failureSignature:key,rootCause:input.rootCause,owner:input.owner,confidence:input.confidence,remediationId:input.remediationId,evidenceSummary:(input.evidence??[]).flatMap(b=>Object.entries(b).filter(([k])=>!/(stdout|stderr|journal)/i.test(k)).map(([,v])=>typeof v==="string"?v:"" )).filter(Boolean).slice(0,20),verificationResult:input.verification?.summary??input.outcome,successCount:(prev?.successCount??0)+(ok?1:0),failureCount:(prev?.failureCount??0)+(ok?0:1),trusted:Boolean(prev?.trusted)||(ok&&input.owner!=="USER"&&input.confidence>=0.95&&(prev?.successCount??0)>=2),updatedAt:new Date().toISOString()};
  this.cases.set(key,redactSecrets(item) as LearnedCase);try{if(this.storagePath!==":memory:"){mkdirSync(dirname(this.storagePath),{recursive:true});writeFileSync(this.storagePath,JSON.stringify(this.all(),null,2),{encoding:"utf8",mode:0o600});}}catch{}return this.cases.get(key)!;
 }
 find(signature:string){return this.cases.get(normalizeFailure(signature).slice(0,512));}
 all(){return [...this.cases.values()];}
}
export function learnedFailureSignature(value:unknown){return normalizeFailure(value).slice(0,4000);}
