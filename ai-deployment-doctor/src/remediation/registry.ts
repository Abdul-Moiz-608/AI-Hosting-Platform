import type { DoctorExecutor, DoctorRequestLike, OperationResult, ValidationResult, FailureClassification, EvidenceBundle } from "../types.js";
import { authorizeAction, type AllowedAction } from "../policy/actions.js";
export interface RemediationDefinition { id:string; title:string; description:string; mutates:boolean; action:AllowedAction; risk:"LOW"|"MEDIUM"|"HIGH"; requiresApproval:boolean; precondition:(r:DoctorRequestLike,e:DoctorExecutor)=>Promise<ValidationResult>; apply:(r:DoctorRequestLike,e:DoctorExecutor)=>Promise<OperationResult>; postcondition:(r:DoctorRequestLike,e:DoctorExecutor)=>Promise<ValidationResult>; }
const actionFor=(id:string):AllowedAction=>id.startsWith("COLLECT_")?"collect_evidence":id.startsWith("VERIFY_RUNTIME")?"verify_runtime":id==="VERIFY_PACKAGE_MANAGER"?"verify_package_manager":id==="REVIEW_GENERATED_UNIT"||id==="REVIEW_EXEC_START"?"review_service_unit":id==="REVIEW_WORKING_DIRECTORY"?"review_working_directory":"apply_remediation";
const safe=(id:string,title:string,description:string,action:AllowedAction=actionFor(id)):RemediationDefinition=>({id,title,description,mutates:id!=="COLLECT_EXECUTABLE_EVIDENCE"&&id!=="COLLECT_STARTUP_EVIDENCE"&&id!=="COLLECT_PORT_HEALTH_EVIDENCE"&&id!=="COLLECT_DEPENDENCY_EVIDENCE"&&id!=="VERIFY_RUNTIME_REQUIREMENT"&&id!=="VERIFY_RUNTIME_VERSION"&&id!=="VERIFY_PACKAGE_MANAGER"&&id!=="REVIEW_GENERATED_UNIT"&&id!=="REVIEW_EXEC_START"&&id!=="REVIEW_WORKING_DIRECTORY"&&id!=="REVIEW_ENVIRONMENT_PRESENCE",action,risk:id.startsWith("RETRY")||id.startsWith("REBUILD")?"MEDIUM":"LOW",requiresApproval:id!=="COLLECT_EXECUTABLE_EVIDENCE"&&id!=="COLLECT_STARTUP_EVIDENCE"&&id!=="COLLECT_PORT_HEALTH_EVIDENCE"&&id!=="COLLECT_DEPENDENCY_EVIDENCE",precondition:async(r,e)=>e.preValidate(r),apply:async(r,e)=>e.applyRemediation(id,r),postcondition:async(r,e)=>e.postValidate(r)});
const restart:RemediationDefinition={id:"RESTART_OWNED_SERVICE",title:"Restart owned service",description:"Restart only the deployment-owned service and verify it.",mutates:true,action:"restart_service",risk:"MEDIUM",requiresApproval:true,precondition:(r,e)=>e.preValidate(r),apply:(r,e)=>e.restart(r),postcondition:(r,e)=>e.healthCheck(r)};
export const REMEDIATION_REGISTRY:ReadonlyMap<string,RemediationDefinition>=new Map([
 ["VERIFY_RUNTIME_REQUIREMENT",safe("VERIFY_RUNTIME_REQUIREMENT","Verify runtime requirement","Validate the runtime requirement against server capabilities.")],
 ["VERIFY_RUNTIME_VERSION",safe("VERIFY_RUNTIME_VERSION","Verify runtime version","Validate the required runtime version.")],
 ["VERIFY_PACKAGE_MANAGER",safe("VERIFY_PACKAGE_MANAGER","Verify package manager","Validate package-manager availability.")],
 ["REVIEW_GENERATED_UNIT",safe("REVIEW_GENERATED_UNIT","Review generated unit","Validate generated service metadata.")],
 ["REVIEW_EXEC_START",safe("REVIEW_EXEC_START","Review ExecStart","Validate executable/start metadata.")],
 ["REVIEW_WORKING_DIRECTORY",safe("REVIEW_WORKING_DIRECTORY","Review working directory","Validate release and working-directory state.")],
 ["COLLECT_EXECUTABLE_EVIDENCE",safe("COLLECT_EXECUTABLE_EVIDENCE","Collect executable evidence","Collect bounded executable evidence.")],
 ["COLLECT_STARTUP_EVIDENCE",safe("COLLECT_STARTUP_EVIDENCE","Collect startup evidence","Collect bounded process/service evidence.")],
 ["COLLECT_PORT_HEALTH_EVIDENCE",safe("COLLECT_PORT_HEALTH_EVIDENCE","Collect port evidence","Collect bounded port/process/health evidence.")],
 ["COLLECT_DEPENDENCY_EVIDENCE",safe("COLLECT_DEPENDENCY_EVIDENCE","Collect dependency evidence","Collect bounded dependency evidence.")],
 ["REVIEW_ENVIRONMENT_PRESENCE",safe("REVIEW_ENVIRONMENT_PRESENCE","Review environment presence","Validate required variable presence without values.")],
 ["RESTART_OWNED_SERVICE",restart],
 ["RETRY_FAILED_STEP",safe("RETRY_FAILED_STEP","Retry failed step","Retry only the correlated failed deployment step after fresh validation.")],
 ["REBUILD_DEPLOYMENT_ARTIFACTS",safe("REBUILD_DEPLOYMENT_ARTIFACTS","Rebuild deployment artifacts","Rebuild generated deployment artifacts using the trusted plan.")],
 ["RELEASE_STALE_PORT",safe("RELEASE_STALE_PORT","Release stale deployment port","Release only a stale port reservation proven to belong to this deployment.")],
 ["REMOVE_STALE_PROCESS",safe("REMOVE_STALE_PROCESS","Remove stale process","Stop only a process proven to belong to the stale deployment.")],
 ["RESTART_OWNED_CONTAINER",safe("RESTART_OWNED_CONTAINER","Restart owned container","Restart only the deployment-owned container.")],
 ["RELOAD_REVERSE_PROXY",safe("RELOAD_REVERSE_PROXY","Reload reverse proxy","Reload proxy only after configuration validation.")],
 ["REPAIR_RELEASE_SYMLINK",safe("REPAIR_RELEASE_SYMLINK","Repair release pointer","Repair the deployment-owned release pointer.")],
 ["REPAIR_VOLUME_MOUNT",safe("REPAIR_VOLUME_MOUNT","Repair volume mount","Repair only deployment-owned volume state.")],
 ["RETRY_TRANSIENT_NETWORK",safe("RETRY_TRANSIENT_NETWORK","Retry transient network operation","Retry a bounded transient network operation.")],
 ["REFRESH_DEPLOYMENT_STATE",safe("REFRESH_DEPLOYMENT_STATE","Refresh deployment state","Reconcile server and orchestrator state before retry.")],
]);
export const APPROVED_REMEDIATION_IDS=[...REMEDIATION_REGISTRY.keys()];
export function getRemediation(id:string){return REMEDIATION_REGISTRY.get(id);}
export async function executeRegisteredRemediation(id:string,r:DoctorRequestLike,e:DoctorExecutor,owner="INFRA" as "LAUNCHFORGE"|"INFRA"|"USER",approved=true,classification:FailureClassification="UNKNOWN"): Promise<{precondition:ValidationResult;operation:OperationResult;postcondition:ValidationResult;freshEvidence?:EvidenceBundle}> {
 const remediation=getRemediation(id); if(!remediation) throw new Error(`Unregistered remediationId: ${id}`);
 const auth=authorizeAction({action:remediation.action,classification,resource:{deploymentJobId:r.deploymentJobId,serverId:r.serverId,serviceName:r.serviceName??undefined},risk:remediation.risk,requiresApproval:remediation.requiresApproval},r,owner,approved);
 if(!auth.allowed)return{precondition:{passed:false,summary:auth.reason},operation:{succeeded:false,summary:auth.reason},postcondition:{passed:false,summary:auth.reason}};
 let freshEvidence:EvidenceBundle|undefined; try{freshEvidence=await e.collectEvidence(r);}catch{}
 const pre=await remediation.precondition(r,e); if(!pre.passed)return{precondition:pre,operation:{succeeded:false,summary:pre.summary},postcondition:pre,freshEvidence};
 let operation:OperationResult; try{operation=await remediation.apply(r,e);}catch(err){operation={succeeded:false,summary:err instanceof Error?err.message:String(err)};}
 let post:ValidationResult={passed:false,summary:"Remediation did not succeed."}; if(operation.succeeded){try{post=await remediation.postcondition(r,e);}catch(err){post={passed:false,summary:err instanceof Error?err.message:String(err)};}}
 return{precondition:pre,operation,postcondition:post,freshEvidence};
}
