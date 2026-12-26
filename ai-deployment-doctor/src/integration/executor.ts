import type { DoctorExecutor, DoctorRequestLike, EvidenceBundle, OperationResult, DeploymentResult, ValidationResult } from "../types.js";
type Json=Record<string,any>;
const sleep=(ms:number)=>new Promise(r=>setTimeout(r,ms));
export class HttpDoctorExecutor implements DoctorExecutor{
 constructor(private readonly baseUrl:string,private readonly fetcher:typeof fetch=fetch,private readonly timeoutMs=120_000){}
 private async call(path:string,request:DoctorRequestLike,body:Json={},attempts=2,timeoutMs=this.timeoutMs):Promise<Json>{
  let last:unknown;
  for(let attempt=1;attempt<=attempts;attempt++){
   const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),timeoutMs);
   try{
    const response=await this.fetcher(`${this.baseUrl.replace(/\/$/,"")}${path}`,{method:"POST",headers:{"Content-Type":"application/json",...(process.env.DOCTOR_SHARED_TOKEN?{"X-Doctor-Token":process.env.DOCTOR_SHARED_TOKEN}:{}),"X-Doctor-Job-Id":request.deploymentJobId,...request.deploymentRunId?{"X-Doctor-Run-Id":request.deploymentRunId}:{}},body:JSON.stringify({deploymentJobId:request.deploymentJobId,serverId:request.serverId,deploymentRunId:request.deploymentRunId,failedStepId:request.failedStepId,...body}),signal:controller.signal});
    const text=await response.text();let data:Json={};try{data=text?JSON.parse(text):{};}catch{data={raw:text.slice(0,2000)};}
    if(response.ok)return data;
    const message=String(data.detail??data.error??data.message??`HTTP ${response.status}`);const retryable=[408,425,429,500,502,503,504].includes(response.status);last=new Error(message);if(!retryable||attempt===attempts)throw last;
   }catch(e){last=e;if(attempt===attempts)throw e;}
   await sleep(250*2**(attempt-1));
   }throw last instanceof Error?last:new Error(String(last));
 }
 private validation(d:Json):ValidationResult{return{passed:d.passed===true,summary:String(d.summary??d.detail??d.message??""),owner:d.owner,checks:Array.isArray(d.checks)?d.checks:undefined,limitation:d.limitation};}
 async preValidate(r:DoctorRequestLike){return this.validation(await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/prevalidate`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},2));}
 async collectEvidence(r:DoctorRequestLike):Promise<EvidenceBundle>{const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/evidence`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},2);const bundle=(d.evidence??d) as Json;return{...bundle,collectedAt:new Date().toISOString(),bounded:bundle.bounded!==false};}
 async applyRemediation(id:string,r:DoctorRequestLike){const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/remediate`,r,{remediationId:id,serverId:r.serverId,deploymentRunId:r.deploymentRunId},1,960_000);return{succeeded:d.succeeded===true,summary:String(d.summary??d.detail??d.message??""),data:d};}
 async postValidate(r:DoctorRequestLike){return this.validation(await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/postvalidate`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},2));}
 async resumeDeployment(r:DoctorRequestLike):Promise<DeploymentResult>{const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/resume`,r,{serverId:r.serverId,failedStepId:r.failedStepId},1);return{succeeded:d.succeeded===true,deploymentRunId:d.run_id??d.deploymentRunId,summary:String(d.summary??d.detail??d.message??""),data:d};}
 async canaryCheck(r:DoctorRequestLike){return this.validation(await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/canary`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},1,660_000));}
 async promote(r:DoctorRequestLike){const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/promote`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},1,660_000);return{succeeded:d.succeeded===true,summary:String(d.summary??d.detail??d.message??""),data:d};}
 async restart(r:DoctorRequestLike){const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/restart`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},1);return{succeeded:d.succeeded===true,summary:String(d.summary??d.detail??d.message??""),data:d};}
 async healthCheck(r:DoctorRequestLike){return this.validation(await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/health`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId,publicUrl:r.publicUrl},2));}
 async rollback(r:DoctorRequestLike){const d=await this.call(`/api/deployment-jobs/${encodeURIComponent(r.deploymentJobId)}/doctor/rollback`,r,{serverId:r.serverId,deploymentRunId:r.deploymentRunId},1);return{succeeded:d.succeeded===true,summary:String(d.summary??d.detail??d.message??""),data:d};}
}
export class UnavailableDoctorExecutor implements DoctorExecutor{private unavailable():never{throw new Error("No Python deployment executor is connected to the doctor.");}preValidate(){return this.unavailable();}collectEvidence(){return this.unavailable();}applyRemediation(){return this.unavailable();}postValidate(){return this.unavailable();}resumeDeployment(){return this.unavailable();}canaryCheck(){return this.unavailable();}promote(){return this.unavailable();}restart(){return this.unavailable();}healthCheck(){return this.unavailable();}rollback(){return this.unavailable();}}
