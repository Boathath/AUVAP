import logging
import time
import re
from datetime import datetime
from typing import Optional, Dict, Any, Callable, List
from src.llm.llm_manager import LLMManager
from src.tools.tool_executor import ToolExecutor
from src.rag.rag_manager import RAGManager
from src.models.cve_candidate import CVECandidate
from src.tools.base import ToolResult
from src.llm.prompts import PromptTemplates
from src.llm.chain_of_thought import (
    ChainOfThoughtReasoner,
    ChainOfThoughtParser,
    ChainOfThoughtPrompts,
    ReasoningStrategy,
)
from src.loop_detection import RepetitionIdentifier, LoopDetectionResult


class CVEVerifier:
    """Verify a single CVE through LLM planning and tool execution.
    
    Supports Chain of Thought (CoT) reasoning for improved decision quality.
    """

    def __init__(
        self,
        llm_manager: LLMManager,
        tool_executor: ToolExecutor,
        rag_manager: Optional[RAGManager] = None,
        dry_run: bool = False,
        progress_callback: Optional[Callable] = None,
        max_retries: int = 2,
        enable_fallback: bool = True,
        use_cot: bool = True,
        enable_loop_detection: bool = True,
    ):
        self.llm_manager = llm_manager
        self.tool_executor = tool_executor
        self.rag_manager = rag_manager
        self.dry_run = dry_run
        self.progress_callback = progress_callback
        self.max_retries = max_retries
        self.enable_fallback = enable_fallback
        self.use_cot = use_cot
        self.logger = logging.getLogger(__name__)

        # Loop detection from AutoPentester paper (arXiv:2510.05605)
        # Reduces wasted steps by up to 90.5% through repetition detection
        self.enable_loop_detection = enable_loop_detection
        self.repetition_identifier: Optional[RepetitionIdentifier] = None
        if enable_loop_detection:
            try:
                self.repetition_identifier = RepetitionIdentifier()
                self.logger.info("RepetitionIdentifier initialized for loop detection")
            except Exception as e:
                self.logger.warning(f"Failed to initialize RepetitionIdentifier: {e}")
                self.repetition_identifier = None

    def verify(
        self, cve: CVECandidate, model_name: Optional[str] = None, force: bool = False
    ) -> dict:
        """
        Verify a single CVE with retry and fallback mechanisms

        Workflow:
        1. LLM generates exploitation plan
        2. Execute tool with retry logic (if not dry-run)
        3. If initial method fails and confidence is low, try fallback
        4. LLM evaluates result with enhanced pattern matching
        5. Store result in RAG
        6. Return verification result

        Returns:
            Verification result dict with verdict, confidence, evidence
        """
        self.logger.info(
            f"Starting verification of {cve.cve_id} on {cve.get_target_string()}"
        )

        try:
            # Step 1: Generate plan
            self._report_progress("planning", cve.cve_id, "")
            plan = self._generate_plan(cve, model_name)

            # Validate plan is a dictionary before using it
            if not isinstance(plan, dict):
                raise ValueError(
                    f"Plan generation returned non-dict: {type(plan)} - {str(plan)[:100]}"
                )

            # Defensive logging before accessing plan
            self.logger.debug(
                f"Plan type: {type(plan)}, keys: {list(plan.keys()) if isinstance(plan, dict) else 'not dict'}"
            )

            self.logger.info(f"Plan: Use {plan['tool']} - {plan['rationale']}")

            # Step 2: Execute tool with retry
            self._report_progress("executing", cve.cve_id, plan["tool"])
            if self.dry_run:
                self.logger.info("Dry-run mode: Skipping tool execution")
                tool_result = ToolResult(
                    success=True,
                    output="[DRY RUN] Simulated execution",
                    error=None,
                    metadata={"execution_time": 0, "tool_name": plan["tool"]},
                )
            else:
                tool_result = self._execute_with_retry(
                    plan["tool"], plan["params"], cve, force
                )

            # Log tool output to RAG
            if self.rag_manager and tool_result.output:
                self.rag_manager.add_tool_output(
                    tool_name=plan["tool"],
                    output=tool_result.output,
                    metadata={"cve_id": cve.cve_id},
                )

            # Step 3: Evaluate result with enhanced pattern matching
            self._report_progress("evaluating", cve.cve_id, "")
            evaluation = self._evaluate_result_enhanced(
                cve, plan["tool"], tool_result, plan["expected_result"], model_name
            )

            # Extract pentest attempt information from pattern matching
            pattern_result = self._check_exploit_patterns(
                tool_result.output, plan["tool"]
            )

            # Ensure pattern_result is a dictionary
            if not isinstance(pattern_result, dict):
                self.logger.warning(
                    f"Pattern result is not a dict: {type(pattern_result)} - {str(pattern_result)[:100]}"
                )
                pattern_result = {
                    "matched": False,
                    "pentest_attempted": False,
                    "pentest_failed_reasons": [],
                }

            # Defensive check before accessing evaluation
            if not isinstance(evaluation, dict):
                self.logger.error(
                    f"EVALUATION IS NOT A DICT: {type(evaluation)} - {str(evaluation)[:200]}"
                )
                evaluation = {
                    "verdict": "ERROR",
                    "confidence": 0,
                    "evidence": [
                        f"Internal error - evaluation not a dict: {type(evaluation)}"
                    ],
                }
            else:
                evaluation["pentest_attempted"] = pattern_result.get(
                    "pentest_attempted", False
                )
                evaluation["pentest_failed_reasons"] = pattern_result.get(
                    "pentest_failed_reasons", []
                )

                # EVIDENCE SANITIZATION: Remove contradictory evidence from LLM hallucinations
                # This prevents claims of "Meterpreter session established" when no session exists
                session_count = 0
                if tool_result.metadata:
                    # Use new field name, fallback to old for backward compatibility
                    session_count = tool_result.metadata.get(
                        "new_sessions_created",
                        tool_result.metadata.get("sessions_established", 0)
                    )

                evaluation["evidence"] = self._sanitize_evidence(
                    evaluation.get("evidence", []),
                    tool_result,
                    evaluation.get("verdict", "INCONCLUSIVE"),
                    session_count,
                )

            # CRITICAL SAFEGUARD: Detection-only tools cannot claim exploitation success
            # nmap_scan is a detection tool - it can CONFIRM but never EXPLOIT
            # This prevents LLM hallucinations from reporting false exploitation
            if plan["tool"] == "nmap_scan" and evaluation["verdict"] in [
                "COMPROMISED",
                "EXPLOITED",
            ]:
                self.logger.warning(
                    f"Correcting invalid verdict: nmap_scan cannot produce {evaluation['verdict']} - "
                    "downgrading to CONFIRMED (detection only)"
                )
                evaluation["verdict"] = "CONFIRMED"
                evaluation["evidence"].append(
                    "Note: Detection tool (nmap) confirmed vulnerability - exploitation not attempted"
                )
                evaluation["pentest_attempted"] = False

            # Step 4: Fallback if low confidence and fallback enabled
            if (
                not self.dry_run
                and self.enable_fallback
                and evaluation["verdict"] == "FALSE_POSITIVE"
                and evaluation["confidence"] < 80
                and tool_result.success
            ):
                self.logger.info(
                    f"Low confidence ({evaluation['confidence']}%), "
                    f"attempting fallback verification"
                )
                self._report_progress("fallback", cve.cve_id, "")
                fallback_result = self._try_fallback_verification(
                    cve, plan["tool"], model_name, force
                )
                if fallback_result:
                    evaluation = fallback_result

            # Step 4b: EXPLOITATION ESCALATION - when CONFIRMED, attempt exploitation
            # This is the key fix: don't stop at detection, try to exploit!
            if (
                not self.dry_run
                and self.enable_fallback
                and evaluation["verdict"] == "CONFIRMED"
                and plan["tool"]
                != "metasploit_exploit"  # Only escalate if we didn't already try MSF
                and not evaluation.get("pentest_attempted", False)
            ):
                self.logger.info(
                    f"Vulnerability CONFIRMED - escalating to exploitation attempt for {cve.cve_id}"
                )
                self._report_progress(
                    "escalating", cve.cve_id, "Attempting exploitation"
                )

                escalation_result = self._try_exploitation_escalation(
                    cve, evaluation.get("evidence", []), model_name, force
                )

                if escalation_result:
                    # Merge escalation results
                    if escalation_result.get("verdict") in ["COMPROMISED", "EXPLOITED"]:
                        # Successful exploitation - use escalation result
                        evaluation = escalation_result
                        self.logger.info(
                            f"Escalation successful: {evaluation['verdict']}"
                        )
                    else:
                        # Exploitation attempted but failed - update original evaluation
                        evaluation["pentest_attempted"] = True
                        evaluation["pentest_failed_reasons"] = escalation_result.get(
                            "pentest_failed_reasons", []
                        )
                        evaluation["evidence"].append(
                            "Exploitation attempted after confirmation but failed"
                        )
                        self.logger.info(
                            f"Escalation attempted but failed: {escalation_result.get('verdict')}"
                        )

            # Step 4c: AGGRESSIVE RETRY - if MSF was used but failed with low confidence,
            # the LLM may have misjudged. Try alternative modules/payloads.
            # This catches cases where sessions WERE created but LLM still said FALSE_POSITIVE
            should_retry_msf = (
                not self.dry_run
                and self.enable_fallback
                and plan["tool"] == "metasploit_exploit"
                and evaluation["verdict"] in ["FALSE_POSITIVE", "INCONCLUSIVE"]
                and evaluation["confidence"] < 85
                and not evaluation.get("session_ground_truth", False)  # Skip if already exploited
            )

            if should_retry_msf:
                self.logger.info(
                    f"Metasploit returned {evaluation['verdict']} with low confidence "
                    f"({evaluation['confidence']}%) - trying alternative modules/payloads"
                )
                self._report_progress(
                    "retrying", cve.cve_id, "Trying alternative exploitation"
                )

                # Get original module to exclude from retry
                original_module = plan.get("params", {}).get("module", "")

                retry_result = self._try_exploitation_escalation(
                    cve,
                    [f"Initial attempt with {original_module} returned {evaluation['verdict']}"],
                    model_name,
                    force,
                )

                if retry_result:
                    if retry_result.get("verdict") in ["COMPROMISED", "EXPLOITED"]:
                        # Retry succeeded! LLM was wrong about first attempt
                        evaluation = retry_result
                        evaluation["evidence"].append(
                            f"Alternative exploitation succeeded after initial {plan.get('params', {}).get('module', 'module')} failed"
                        )
                        self.logger.info(
                            f"Aggressive retry successful: {evaluation['verdict']}"
                        )
                    else:
                        # Aggregate retry info into evaluation
                        evaluation["pentest_attempted"] = True
                        existing_reasons = evaluation.get("pentest_failed_reasons", [])
                        retry_reasons = retry_result.get("pentest_failed_reasons", [])
                        evaluation["pentest_failed_reasons"] = existing_reasons + retry_reasons
                        evaluation["evidence"].append(
                            f"Alternative modules also failed: {len(retry_reasons)} additional attempts"
                        )

            # Step 4d: PRIVILEGE ESCALATION - if exploitation succeeded, try to escalate
            # This upgrades EXPLOITED to COMPROMISED for full system access demonstration
            if (
                not self.dry_run
                and evaluation["verdict"] == "EXPLOITED"
                and evaluation.get("session_ids")
            ):
                self.logger.info(
                    f"Exploitation successful - attempting privilege escalation for {cve.cve_id}"
                )
                self._report_progress(
                    "escalating_privileges", cve.cve_id, "Attempting privilege escalation"
                )

                evaluation = self._attempt_privilege_escalation(
                    cve,
                    evaluation.get("session_ids", []),
                    evaluation,
                )

            # Step 5: Store result in RAG
            self._report_progress("storing", cve.cve_id, "")
            if self.rag_manager:
                # Extract module used if applicable
                module_used = None
                if plan["tool"] == "metasploit_exploit":
                    module_used = (
                        tool_result.metadata.get("module")
                        if tool_result.metadata
                        else plan["params"].get("module")
                    )

                self.rag_manager.add_verification_result(
                    cve_id=cve.cve_id,
                    target=cve.get_target_string(),
                    result=str(evaluation),
                    success=(
                        evaluation["verdict"]
                        in ["COMPROMISED", "EXPLOITED", "CONFIRMED"]
                    ),
                    metadata={
                        "verdict": evaluation["verdict"],
                        "confidence": evaluation["confidence"],
                        "module_used": module_used,
                    },
                )

                # Store false positive pattern if applicable
                if evaluation["verdict"] == "FALSE_POSITIVE":
                    pattern = self._extract_fp_pattern(cve, tool_result)
                    self.rag_manager.add_false_positive(
                        cve_id=cve.cve_id,
                        target=cve.get_target_string(),
                        reason=pattern,
                    )

            # Step 6: Return result
            execution_time = 0
            if tool_result.metadata:
                execution_time = tool_result.metadata.get("execution_time", 0)

            # Build comprehensive result with Metasploit details
            result = {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "verdict": evaluation["verdict"],
                "confidence": evaluation["confidence"],
                "evidence": evaluation["evidence"],
                "tool_used": plan["tool"],
                "execution_time": execution_time,
                "timestamp": datetime.now().isoformat(),
                "retries": (
                    tool_result.metadata.get("retries", 0)
                    if tool_result.metadata
                    else 0
                ),
                "pentest_attempted": evaluation.get("pentest_attempted", False),
                "pentest_failed_reasons": evaluation.get("pentest_failed_reasons", []),
            }

            # Add detailed Metasploit execution info if available
            if (
                tool_result.metadata
                and isinstance(tool_result.metadata, dict)
                and isinstance(plan, dict)
                and plan.get("tool") == "metasploit_exploit"
            ):
                            result["metasploit_details"] = {
                    "module": tool_result.metadata.get("module"),
                    "payload": tool_result.metadata.get("payload"),
                    "target": tool_result.metadata.get("target"),
                    "port": tool_result.metadata.get("port"),
                    # Use new field name, fallback to old for backward compatibility
                    "sessions": tool_result.metadata.get(
                        "new_sessions_created",
                        tool_result.metadata.get("sessions_established", 0)
                    ),
                    "commands_used": tool_result.metadata.get(
                        "metasploit_commands", []
                    ),
                    "parameters_sent": tool_result.metadata.get("parameters_sent", {}),
                    # Add diagnostic fields for debugging failed exploits
                    "exploit_output": tool_result.metadata.get("exploit_output", ""),
                    "failure_analysis": tool_result.metadata.get(
                        "failure_analysis", ""
                    ),
                    "payload_supported": tool_result.metadata.get("payload_supported"),
                    "lhost_lport_supported": tool_result.metadata.get(
                        "lhost_lport_supported"
                    ),
                    "module_options": tool_result.metadata.get("module_options", []),
                }

            # Add escalation Metasploit details if available (from escalation after nmap)
            if evaluation.get("escalation_metasploit_details"):
                result["metasploit_details"] = evaluation[
                    "escalation_metasploit_details"
                ]

            # Build comprehensive exploitation_details section
            pentest_attempted = evaluation.get("pentest_attempted", False)
            pentest_failed = pentest_attempted and evaluation["verdict"] not in [
                "EXPLOITED",
                "COMPROMISED",
            ]

            # Determine exploitation status and impact
            if evaluation["verdict"] in ["EXPLOITED", "COMPROMISED"]:
                exploit_status = "Exploitation Successful"
                impact = "Full system compromise achieved"
                evidence_type = "Active exploitation with shell/session obtained"
            elif pentest_attempted and pentest_failed:
                exploit_status = "Vulnerability Confirmed - Exploit Failed"
                impact = "Vulnerability exists but exploit attempt failed"
                evidence_type = "Vulnerability detected, exploit attempted but failed"
            elif evaluation["verdict"] == "CONFIRMED":
                exploit_status = "Vulnerability Confirmed - Not Exploited"
                impact = (
                    "Vulnerability exists, exploitation not attempted or not possible"
                )
                evidence_type = "Vulnerability detected via scanning"
            else:
                exploit_status = evaluation["verdict"]
                impact = "Status unclear or false positive"
                evidence_type = "Detection only"

            # Build detailed failure reasons
            failure_reasons = evaluation.get("pentest_failed_reasons", [])
            if pentest_failed and not failure_reasons:
                failure_reasons = [
                    "Exploitation attempted but no specific failure reason captured"
                ]

            result["exploitation_details"] = {
                "status": exploit_status,
                "impact": impact,
                "evidence_type": evidence_type,
                "pentest_attempted": pentest_attempted,
                "pentest_result": (
                    "Exploit successful"
                    if evaluation["verdict"] in ["EXPLOITED", "COMPROMISED"]
                    else (
                        "Exploit attempted but failed"
                        if pentest_failed
                        else "No exploitation attempted"
                    )
                ),
                "exploit_failure_reasons": failure_reasons if pentest_failed else [],
            }

            # Add methodology section
            if plan["tool"] == "nmap_scan":
                result["methodology"] = {
                    "method": "Nmap NSE Script Verification",
                    "process": [
                        "Ran Nmap with NSE vulnerability scripts",
                        "Analyzed script output for vulnerability indicators",
                        "Confirmed vulnerable service/version",
                        "Nmap does not perform exploitation - detection only",
                    ],
                    "exploit_attempt_details": {
                        "attempted": pentest_attempted,
                        "succeeded": evaluation["verdict"]
                        in ["EXPLOITED", "COMPROMISED"],
                        "note": (
                            "Escalated to Metasploit after Nmap confirmation"
                            if pentest_attempted
                            else "Nmap is a scanning tool, not an exploitation tool"
                        ),
                    },
                }
            elif plan["tool"] == "metasploit_exploit":
                result["methodology"] = {
                    "method": "Metasploit Framework Exploitation",
                    "process": [
                        "Loaded appropriate exploit module",
                        "Configured target and payload options",
                        "Executed exploit against target",
                        "Monitored for session establishment",
                    ],
                    "exploit_attempt_details": {
                        "attempted": True,
                        "succeeded": evaluation["verdict"]
                        in ["EXPLOITED", "COMPROMISED"],
                        "failure_details": failure_reasons if pentest_failed else [],
                    },
                }

            # Add verification metrics
            result["verification_metrics"] = {
                "timestamp": datetime.now().isoformat(),
                "execution_time_seconds": execution_time,
                "retry_attempts": (
                    tool_result.metadata.get("retries", 0)
                    if tool_result.metadata
                    else 0
                ),
                "performance_note": f"Completed in {execution_time} seconds",
                "reliability_note": (
                    "No retries required"
                    if (
                        not tool_result.metadata
                        or tool_result.metadata.get("retries", 0) == 0
                    )
                    else f"Required {tool_result.metadata.get('retries', 0)} retries"
                ),
            }

            # Add CoT metrics if Chain of Thought reasoning was used
            if evaluation.get("cot_enabled"):
                result["cot_metrics"] = {
                    "enabled": True,
                    "reasoning_steps": evaluation.get("cot_steps", 0),
                    "cot_confidence": evaluation.get("cot_confidence", 0),
                    "thinking_preview": evaluation.get("cot_thinking", "")[:200],
                }
                self.logger.info(
                    f"CoT metrics for {cve.cve_id}: steps={evaluation.get('cot_steps', 0)}, "
                    f"confidence={evaluation.get('cot_confidence', 0)}"
                )
            else:
                result["cot_metrics"] = {"enabled": False}

            return result

        except Exception as e:
            self.logger.error(f"Verification failed for {cve.cve_id}: {e}")
            return {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "verdict": "ERROR",
                "confidence": 0,
                "evidence": [str(e)],
                "tool_used": None,
                "execution_time": 0,
                "timestamp": datetime.now().isoformat(),
                "retries": 0,
                "pentest_attempted": False,
                "pentest_failed_reasons": [],
            }

    def _generate_plan(self, cve: CVECandidate, model_name: Optional[str]) -> dict:
        """Generate exploitation plan via LLM with service validation and module info.
        
        When CoT is enabled, uses structured reasoning for better decision quality.
        """

        # 1. Check RAG for verified module (Cache Hit)
        if self.rag_manager:
            verified_module = self.rag_manager.get_verified_module(cve.cve_id)
            if verified_module:
                self.logger.info(
                    f"RAG Cache Hit: Found verified module {verified_module} for {cve.cve_id}"
                )
                # Get best payload for verified module
                payload = self._get_best_payload_for_module(verified_module, cve)
                return {
                    "tool": "metasploit_exploit",
                    "params": {
                        "module": verified_module,
                        "target": cve.target,
                        "port": cve.port,
                        "payload": payload,
                        "lport": 4444,
                    },
                    "rationale": f"Using previously verified module {verified_module} from RAG cache.",
                    "expected_result": "Shell session established",
                }

        # 2. CHECK SERVICE COMPATIBILITY FIRST
        # This prevents selecting wrong modules (e.g., SSH exploit for PostgreSQL port)
        compatibility = PromptTemplates.check_service_compatibility(
            cve.cve_id, cve.port, cve.service
        )

        if not compatibility["compatible"] and compatibility["confidence"] < 50:
            # Service mismatch detected - force reconnaissance first
            self.logger.warning(
                f"Service mismatch detected for {cve.cve_id} on port {cve.port}: "
                f"{compatibility['reason']}"
            )
            self.logger.info("Forcing reconnaissance to identify actual service")

            # Return a reconnaissance plan instead of exploitation
            return self._generate_recon_plan(cve, model_name, compatibility)

        # 3. Search Metasploit for modules WITH DETAILED INFO
        msf_tool = self.tool_executor.get_tool("metasploit_exploit")
        modules = []
        module_details = []

        if msf_tool:
            try:
                self.logger.info(f"Searching Metasploit for {cve.cve_id} with detailed info...")

                # Try to get detailed module info (new method)
                if hasattr(msf_tool, "search_modules_with_details"):
                    module_details = msf_tool.search_modules_with_details(cve.cve_id, max_results=5)
                    self.logger.info(f"Found {len(module_details)} modules with detailed info")

                # Fallback to basic search if no detailed info
                if not module_details:
                    modules = msf_tool.search_modules(cve.cve_id)
                    self.logger.info(f"Found {len(modules)} modules via basic search")

            except Exception as e:
                self.logger.warning(f"Failed to search Metasploit modules: {e}")

        # 4. Generate exploitation plan - USE COT IF ENABLED
        if self.use_cot:
            return self._generate_plan_with_cot(
                cve, model_name, module_details, modules, msf_tool
            )

        # Standard (non-CoT) path
        if module_details:
            # Use new intelligent prompt with real module data
            prompt = PromptTemplates.plan_exploitation_with_module_info(
                cve, module_details, recon_results=""
            )
            self.logger.info("Using intelligent exploitation prompt with module details")
        else:
            # Fallback to old prompt
            prompt = PromptTemplates.plan_exploitation(cve)

            # Add basic module list if available
            if modules:
                msf_context = "\n\nAvailable Metasploit Modules found in local search:\n"
                for mod in modules[:10]:
                    msf_context += f"- {mod['name']}: {mod.get('description', 'No description')}\n"
                prompt += msf_context
                prompt += "\n\nIMPORTANT: Prefer using one of the Available Metasploit Modules listed above if relevant."

            # Add dynamic payload information
            if modules:
                payload_context = self._get_payload_context_for_llm(modules)
                if payload_context:
                    prompt += payload_context

        try:
            response_str = self.llm_manager.call_with_rag(
                prompt=prompt,
                cve_id=cve.cve_id,
                model=model_name,
                rag_manager=self.rag_manager,
                json_mode=True,
            )

            parsed_json = self.llm_manager.parse_json_response(response_str)

        except Exception as e:
            raise ValueError(f"LLM plan generation failed: {e}")

        if not isinstance(parsed_json, dict):
            raise ValueError(
                f"LLM returned non-dict response: {type(parsed_json)} - {str(parsed_json)[:100]}"
            )

        # Validate plan structure
        required_fields = ["tool", "params", "rationale", "expected_result"]
        if not all(field in parsed_json for field in required_fields):
            raise ValueError(f"Plan missing required fields: {required_fields}")

        # 5. VALIDATE the plan against service requirements
        parsed_json = self._validate_plan_service_match(parsed_json, cve, modules or module_details)

        # 6. VALIDATE options against actual module requirements (NEW)
        if parsed_json.get("tool") == "metasploit_exploit" and msf_tool:
            parsed_json = self._validate_and_fix_exploit_params(parsed_json, msf_tool, cve)

        return parsed_json

    def _generate_plan_with_cot(
        self,
        cve: CVECandidate,
        model_name: Optional[str],
        module_details: List[Dict],
        modules: List[Dict],
        msf_tool: Any,
    ) -> dict:
        """Generate exploitation plan using Chain of Thought reasoning."""
        self.logger.info(f"Using Chain of Thought reasoning for {cve.cve_id}")

        # Build available modules list
        available_modules = module_details or modules

        # Use CoT-enhanced prompt
        prompt = PromptTemplates.plan_exploitation_cot(
            cve=cve,
            available_modules=available_modules,
            recon_results="",
        )

        # Add dynamic payload information
        if available_modules:
            payload_context = self._get_payload_context_for_llm(available_modules)
            if payload_context:
                prompt += payload_context

        try:
            # Use CoT-enabled call
            parsed_json, cot_result = self.llm_manager.call_with_cot_json(
                prompt=prompt,
                model=model_name,
            )

            # Log CoT reasoning for debugging
            if cot_result.get("thinking"):
                self.logger.debug(f"CoT Reasoning: {cot_result['thinking'][:500]}...")
            if cot_result.get("confidence"):
                self.logger.info(f"CoT Confidence: {cot_result['confidence']}")

        except Exception as e:
            self.logger.warning(f"CoT plan generation failed: {e}, falling back to standard")
            # Fall back to standard method
            return self._generate_plan_standard(cve, model_name, module_details, modules)

        if not isinstance(parsed_json, dict) or not parsed_json:
            self.logger.warning("CoT returned invalid result, falling back to standard")
            return self._generate_plan_standard(cve, model_name, module_details, modules)

        # Validate plan structure
        required_fields = ["tool", "params", "rationale", "expected_result"]
        if not all(field in parsed_json for field in required_fields):
            self.logger.warning(f"CoT plan missing fields, falling back to standard")
            return self._generate_plan_standard(cve, model_name, module_details, modules)

        # Add CoT metadata to plan
        parsed_json["_cot_confidence"] = cot_result.get("confidence", 0)
        parsed_json["_cot_reasoning"] = cot_result.get("thinking", "")[:500]

        # Validate the plan
        parsed_json = self._validate_plan_service_match(parsed_json, cve, modules or module_details)

        if parsed_json.get("tool") == "metasploit_exploit" and msf_tool:
            parsed_json = self._validate_and_fix_exploit_params(parsed_json, msf_tool, cve)

        return parsed_json

    def _generate_plan_standard(
        self,
        cve: CVECandidate,
        model_name: Optional[str],
        module_details: List[Dict],
        modules: List[Dict],
    ) -> dict:
        """Standard (non-CoT) plan generation - used as fallback."""
        if module_details:
            prompt = PromptTemplates.plan_exploitation_with_module_info(
                cve, module_details, recon_results=""
            )
        else:
            prompt = PromptTemplates.plan_exploitation(cve)
            if modules:
                msf_context = "\n\nAvailable Metasploit Modules:\n"
                for mod in modules[:10]:
                    msf_context += f"- {mod['name']}: {mod.get('description', 'No description')}\n"
                prompt += msf_context

        response_str = self.llm_manager.call_with_rag(
            prompt=prompt,
            cve_id=cve.cve_id,
            model=model_name,
            rag_manager=self.rag_manager,
            json_mode=True,
        )

        return self.llm_manager.parse_json_response(response_str)

    def _get_best_payload_for_module(
        self, module_path: str, cve: CVECandidate
    ) -> str:
        """Get the best payload for a module using the module info provider."""
        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if msf_tool and hasattr(msf_tool, "get_best_payload"):
                # Infer platform from port/service
                platform = ""
                port_int = int(cve.port) if cve.port else 0
                if port_int in [139, 445, 3389, 135]:
                    platform = "windows"
                elif port_int in [22, 21, 23, 5900, 6667, 3306, 5432]:
                    platform = "unix"

                payload = msf_tool.get_best_payload(
                    module_path, target_platform=platform, prefer_bind=True
                )
                if payload:
                    return payload
        except Exception as e:
            self.logger.debug(f"Failed to get best payload: {e}")

        # Fallback
        return "cmd/unix/bind_perl"

    def _validate_and_fix_exploit_params(
        self, plan: dict, msf_tool: Any, cve: CVECandidate
    ) -> dict:
        """Validate and fix exploit parameters against actual module requirements."""
        params = plan.get("params", {})
        module_path = params.get("module", "")

        if not module_path:
            return plan

        # Skip validation if tool doesn't support it
        if not hasattr(msf_tool, "validate_exploit_params"):
            return plan

        try:
            # Validate options
            is_valid, errors, corrected = msf_tool.validate_exploit_params(
                module_path, params
            )

            if errors:
                for err in errors:
                    self.logger.warning(f"Param validation: {err}")

            # Apply corrections
            if corrected != params:
                self.logger.info(f"Applied parameter corrections for {module_path}")
                plan["params"] = corrected

                # If payload was removed, get a valid one
                if "payload" not in corrected and "payload" in params:
                    best_payload = self._get_best_payload_for_module(module_path, cve)
                    plan["params"]["payload"] = best_payload
                    self.logger.info(f"Set payload to {best_payload}")

            # Get best payload if none specified
            if "payload" not in plan["params"]:
                best_payload = self._get_best_payload_for_module(module_path, cve)
                plan["params"]["payload"] = best_payload

            # Handle missing authentication credentials
            # If the module requires USERNAME/PASSWORD and they're not provided,
            # inject default credentials to attempt exploitation
            plan = self._inject_default_credentials(plan, msf_tool, module_path, cve)

        except Exception as e:
            self.logger.warning(f"Parameter validation failed: {e}")

        return plan

    def _inject_default_credentials(
        self, plan: dict, msf_tool: Any, module_path: str, cve: CVECandidate
    ) -> dict:
        """
        Inject default credentials if the module requires authentication but none provided.

        Many database and service exploits require credentials. When the LLM doesn't
        provide them, we inject common default credentials to increase the chance
        of successful exploitation in lab environments.

        Args:
            plan: The exploitation plan
            msf_tool: Metasploit tool instance
            module_path: The module path being used
            cve: CVE candidate with target info

        Returns:
            Updated plan with credentials if needed
        """
        params = plan.get("params", {})

        # Get module info to check required options
        module_info = None
        if hasattr(msf_tool, "get_module_info"):
            try:
                module_info = msf_tool.get_module_info(module_path)
            except Exception:
                pass

        # Also try to get options dict
        module_options = {}
        if hasattr(msf_tool, "_get_module_options"):
            try:
                module_options = msf_tool._get_module_options(module_path)
            except Exception:
                pass

        # Determine required options
        required_options = []
        if module_info and hasattr(module_info, "required_options"):
            required_options = module_info.required_options
        elif module_options:
            required_options = [
                k for k, v in module_options.items()
                if isinstance(v, dict) and v.get("required", False)
            ]

        # Check for credential requirements
        needs_username = any(
            opt.upper() in ["USERNAME", "USER", "DBUSER", "SMBUser"]
            for opt in required_options
        )
        needs_password = any(
            opt.upper() in ["PASSWORD", "PASS", "DBPASS", "SMBPass"]
            for opt in required_options
        )

        # Check if credentials are already provided (case-insensitive)
        param_keys_lower = {k.lower() for k in params.keys()}
        has_username = any(
            k in param_keys_lower for k in ["username", "user", "dbuser", "smbuser"]
        )
        has_password = any(
            k in param_keys_lower for k in ["password", "pass", "dbpass", "smbpass"]
        )

        # Service-specific default credentials
        # These are common defaults found in lab environments and vulnerable systems
        port_int = int(cve.port) if cve.port else 0
        service = (cve.service or "").lower()
        module_lower = module_path.lower()

        default_creds = self._get_default_credentials(port_int, service, module_lower)

        if needs_username and not has_username:
            # Determine the correct option name from required_options
            username_opt = "USERNAME"
            for opt in required_options:
                if opt.upper() in ["USERNAME", "USER", "DBUSER", "SMBUser"]:
                    username_opt = opt
                    break
            params[username_opt] = default_creds["username"]
            self.logger.info(
                f"Injected default {username_opt}='{default_creds['username']}' "
                f"for module {module_path}"
            )

        if needs_password and not has_password:
            # Determine the correct option name from required_options
            password_opt = "PASSWORD"
            for opt in required_options:
                if opt.upper() in ["PASSWORD", "PASS", "DBPASS", "SMBPass"]:
                    password_opt = opt
                    break
            params[password_opt] = default_creds["password"]
            self.logger.info(
                f"Injected default {password_opt}='{default_creds['password']}' "
                f"for module {module_path}"
            )

        plan["params"] = params
        return plan

    def _get_default_credentials(
        self, port: int, service: str, module_path: str
    ) -> Dict[str, str]:
        """
        Get default credentials based on service type.

        These are common default credentials found in lab environments,
        development setups, and vulnerable systems.

        Args:
            port: Target port number
            service: Service name
            module_path: Module path for additional context

        Returns:
            Dict with 'username' and 'password' keys
        """
        # MySQL defaults (port 3306)
        if port == 3306 or "mysql" in service or "mysql" in module_path:
            return {"username": "root", "password": ""}

        # PostgreSQL defaults (port 5432)
        if port == 5432 or "postgres" in service or "postgres" in module_path:
            return {"username": "postgres", "password": "postgres"}

        # MSSQL defaults (port 1433)
        if port == 1433 or "mssql" in service or "mssql" in module_path:
            return {"username": "sa", "password": ""}

        # FTP defaults (port 21)
        if port == 21 or "ftp" in service or "ftp" in module_path:
            return {"username": "anonymous", "password": "anonymous@"}

        # SSH defaults (port 22)
        if port == 22 or "ssh" in service or "ssh" in module_path:
            return {"username": "root", "password": "root"}

        # Telnet defaults (port 23)
        if port == 23 or "telnet" in service or "telnet" in module_path:
            return {"username": "root", "password": "root"}

        # VNC defaults (ports 5900-5910)
        if 5900 <= port <= 5910 or "vnc" in service or "vnc" in module_path:
            return {"username": "", "password": "password"}

        # SMB/Windows defaults (ports 139, 445)
        if port in [139, 445] or "smb" in service or "smb" in module_path:
            return {"username": "Administrator", "password": ""}

        # RDP defaults (port 3389)
        if port == 3389 or "rdp" in service or "rdp" in module_path:
            return {"username": "Administrator", "password": ""}

        # HTTP basic auth defaults
        if port in [80, 8080, 443, 8443] or "http" in service:
            return {"username": "admin", "password": "admin"}

        # Generic fallback
        return {"username": "root", "password": "root"}

    def _generate_recon_plan(
        self, cve: CVECandidate, model_name: Optional[str], compatibility: dict
    ) -> dict:
        """Generate a reconnaissance plan when service mismatch is detected"""

        # Get CVE requirements to determine what service we're looking for
        cve_req = PromptTemplates.get_cve_requirements(cve.cve_id)

        # Determine appropriate port to scan
        target_port = cve.port
        nse_scripts = ["vulners", "banner"]

        if cve_req:
            required_ports = cve_req.get("required_ports", [])
            required_services = cve_req.get("required_services", [])

            # If current port isn't in required ports, suggest scanning the correct port
            port_int = int(cve.port) if cve.port else 0
            if required_ports and port_int not in required_ports:
                # Scan the first required port instead
                target_port = str(required_ports[0])
                self.logger.info(
                    f"CVE {cve.cve_id} requires ports {required_ports}, "
                    f"scanning port {target_port} instead of {cve.port}"
                )

            # Select appropriate NSE scripts based on required service
            if any(s in required_services for s in ["ssh", "openssh"]):
                nse_scripts = ["ssh-hostkey", "ssh-auth-methods", "vulners", "banner"]
            elif any(s in required_services for s in ["smb", "cifs", "microsoft-ds"]):
                nse_scripts = ["smb-os-discovery", "smb-vuln-ms17-010", "vulners"]
            elif any(s in required_services for s in ["http", "https", "web"]):
                nse_scripts = [
                    "http-title",
                    "http-server-header",
                    "http-methods",
                    "vulners",
                ]
            elif any(s in required_services for s in ["irc", "ircd"]):
                nse_scripts = ["irc-info", "irc-unrealircd-backdoor", "banner"]
            elif any(s in required_services for s in ["ftp", "vsftpd"]):
                nse_scripts = ["ftp-anon", "ftp-syst", "vulners", "banner"]
            elif any(s in required_services for s in ["postgresql", "postgres"]):
                nse_scripts = ["pgsql-brute", "ssl-cert", "banner"]

        return {
            "tool": "nmap_scan",
            "params": {
                "target": cve.target,
                "port": target_port,
                "scan_type": "nse",
                "nse_scripts": nse_scripts,
                "output_format": "xml",
            },
            "rationale": (
                f"Service mismatch detected: {compatibility['reason']}. "
                f"Running reconnaissance to identify actual service on port {target_port}."
            ),
            "expected_result": "Service identification and version detection",
            "_recon_triggered": True,  # Flag for pipeline to know this was auto-triggered
        }

    def _validate_plan_service_match(
        self, plan: dict, cve: CVECandidate, available_modules: List[dict]
    ) -> dict:
        """Validate and fix the plan if there's a service mismatch"""

        if plan.get("tool") != "metasploit_exploit":
            return plan  # Only validate metasploit plans

        params = plan.get("params", {})
        module_path = params.get("module", "")

        if not module_path:
            return plan

        # Check for common mismatches
        port_int = int(cve.port) if cve.port else 0
        port_info = PromptTemplates.get_service_info(port_int)
        expected_service = port_info.get("service", "unknown")

        # Define incompatible combinations
        incompatible = False
        reason = ""

        # SSH module on non-SSH port
        if "ssh" in module_path.lower() and port_int not in [22, 2222]:
            if expected_service not in ["ssh", "unknown"]:
                incompatible = True
                reason = f"SSH module selected but port {port_int} typically runs {expected_service}"

        # SMB module on non-SMB port
        if any(x in module_path.lower() for x in ["smb", "ms17", "ms08"]):
            if port_int not in [139, 445]:
                if expected_service not in [
                    "smb",
                    "microsoft-ds",
                    "netbios-ssn",
                    "unknown",
                ]:
                    incompatible = True
                    reason = f"SMB module selected but port {port_int} typically runs {expected_service}"

        # HTTP module on non-HTTP port
        if any(
            x in module_path.lower() for x in ["http", "struts", "tomcat", "apache"]
        ):
            if port_int not in [80, 443, 8080, 8443, 8000, 8888]:
                if expected_service not in ["http", "https", "http-proxy", "unknown"]:
                    incompatible = True
                    reason = f"HTTP module selected but port {port_int} typically runs {expected_service}"

        # IRC module on non-IRC port
        if "irc" in module_path.lower():
            if port_int not in [6667, 6697, 6666, 6668, 6669, 7000]:
                if expected_service not in ["irc", "ircs", "unknown"]:
                    incompatible = True
                    reason = f"IRC module selected but port {port_int} typically runs {expected_service}"

        if incompatible:
            self.logger.warning(f"Plan validation failed: {reason}")
            self.logger.info("Converting to reconnaissance plan")

            # Return a recon plan instead
            return {
                "tool": "nmap_scan",
                "params": {
                    "target": cve.target,
                    "port": cve.port,
                    "scan_type": "nse",
                    "nse_scripts": ["vulners", "banner"],
                    "output_format": "xml",
                },
                "rationale": f"Original plan rejected: {reason}. Running recon first.",
                "expected_result": "Service identification",
                "_validation_failed": True,
                "_original_module": module_path,
            }

        return plan

    def _evaluate_result(
        self,
        cve: CVECandidate,
        tool_name: str,
        tool_result: ToolResult,
        expected_result: str,
        model_name: Optional[str],
    ) -> dict:
        """Evaluate tool execution result via LLM (legacy method)"""
        return self._evaluate_result_enhanced(
            cve, tool_name, tool_result, expected_result, model_name
        )

    def _evaluate_result_enhanced(
        self,
        cve: CVECandidate,
        tool_name: str,
        tool_result: ToolResult,
        expected_result: str,
        model_name: Optional[str],
    ) -> dict:
        """
        Enhanced evaluation with pattern matching and nuanced failure handling.

        CRITICAL: Session count from Metasploit is GROUND TRUTH.
        If sessions were created, the exploit WORKED - period.
        LLM evaluation is only used for failure analysis, not to override ground truth.
        """
        # GROUND TRUTH CHECK: Session count is the definitive indicator of exploitation
        # This MUST be checked BEFORE any pattern matching or LLM evaluation
        if tool_result.metadata:
            new_sessions = tool_result.metadata.get(
                "new_sessions_created",
                tool_result.metadata.get("sessions_established", 0)
            )
            new_session_ids = tool_result.metadata.get("new_session_ids", [])

            if new_sessions > 0:
                # SESSIONS CREATED = EXPLOITATION SUCCESSFUL - NO LLM OVERRIDE
                self.logger.info(
                    f"GROUND TRUTH: {new_sessions} session(s) created - "
                    f"verdict is EXPLOITED (session IDs: {new_session_ids})"
                )

                # Extract relevant evidence from tool output
                evidence_lines = []
                if tool_result.output:
                    for line in tool_result.output.split("\n"):
                        line_lower = line.lower()
                        if any(kw in line_lower for kw in [
                            "session", "opened", "meterpreter", "shell",
                            "[+]", "success", "established"
                        ]):
                            evidence_lines.append(line.strip())
                            if len(evidence_lines) >= 5:
                                break

                return {
                    "verdict": "EXPLOITED",
                    "confidence": 100,
                    "evidence": [
                        f"GROUND TRUTH: {new_sessions} Metasploit session(s) created",
                        f"Session ID(s): {new_session_ids}",
                        "Exploitation definitively successful - shell/session obtained",
                    ] + evidence_lines[:5],
                    "pentest_attempted": True,
                    "pentest_failed_reasons": [],
                    "session_ground_truth": True,
                    "sessions_created": new_sessions,
                    "session_ids": new_session_ids,
                }

        # Check for exploit success patterns first
        pattern_result = self._check_exploit_patterns(tool_result.output, tool_name)

        if not tool_result.success:
            error_msg = tool_result.error or ""

            # Distinguish between different failure types
            if any(
                indicator in error_msg.lower()
                for indicator in ["timeout", "connection refused", "no route to host"]
            ):
                # Network issues - inconclusive, not false positive
                return {
                    "verdict": "INCONCLUSIVE",
                    "confidence": 40,
                    "evidence": [
                        f"Network connectivity issue: {error_msg}",
                        "Unable to determine vulnerability status",
                        "Recommendation: Verify network access and retry",
                    ],
                }
            elif (
                "permission denied" in error_msg.lower()
                or "unauthorized" in error_msg.lower()
            ):
                # Authentication issues - needs investigation
                return {
                    "verdict": "INCONCLUSIVE",
                    "confidence": 30,
                    "evidence": [
                        f"Authentication/authorization issue: {error_msg}",
                        "Cannot verify without proper credentials",
                        "Recommendation: Check tool permissions and credentials",
                    ],
                }
            else:
                # True execution failure - conservative approach
                return {
                    "verdict": "INCONCLUSIVE",
                    "confidence": 50,
                    "evidence": [
                        f"Tool execution failed: {error_msg}",
                        "Unable to complete verification",
                        "Recommendation: Manual review required",
                    ],
                }

        # Tool succeeded - check pattern matching results
        if isinstance(pattern_result, dict) and pattern_result.get("matched", False):
            return {
                "verdict": pattern_result.get("verdict", "CONFIRMED"),
                "confidence": pattern_result.get("confidence", 50),
                "evidence": pattern_result.get("evidence", ["Pattern matched"]),
            }

        # Fall back to LLM evaluation
        try:
            parsed_json = None
            cot_metadata = {}

            if self.use_cot:
                # Use Chain of Thought reasoning for evaluation
                self.logger.debug("Using CoT reasoning for result evaluation")

                # Create a wrapper function for the LLM call
                def llm_call_wrapper(prompt: str, system_prompt: Optional[str] = None, **kwargs):
                    return self.llm_manager.call_with_rag(
                        prompt=prompt,
                        cve_id=cve.cve_id,
                        model=model_name,
                        rag_manager=self.rag_manager,
                        json_mode=False,  # CoT uses structured text output
                    )

                cot_reasoner = ChainOfThoughtReasoner(
                    llm_call_func=llm_call_wrapper,
                    default_strategy=ReasoningStrategy.ZERO_SHOT_COT,
                )

                chain, evaluation = cot_reasoner.reason_for_evaluation(
                    cve_id=cve.cve_id,
                    tool_name=tool_name,
                    tool_output=tool_result.output,
                    expected_result=expected_result,
                )

                # Store CoT metadata for logging/debugging
                cot_metadata = {
                    "cot_enabled": True,
                    "cot_steps": len(chain.steps),
                    "cot_confidence": chain.final_confidence,
                    "cot_thinking": chain.metadata.get("thinking", "")[:500],
                }

                if evaluation:
                    parsed_json = evaluation
                    # Use CoT confidence if available and higher quality
                    if chain.final_confidence > 0:
                        parsed_json["cot_confidence"] = chain.final_confidence
                    self.logger.info(
                        f"CoT evaluation: {len(chain.steps)} reasoning steps, "
                        f"confidence={chain.final_confidence}"
                    )
                else:
                    self.logger.warning(
                        "CoT failed to extract JSON, falling back to standard evaluation"
                    )

            # Standard evaluation (fallback if CoT disabled or failed)
            if parsed_json is None:
                prompt = PromptTemplates.evaluate_result_enhanced(
                    cve, tool_name, tool_result.output, expected_result
                )
                response_str = self.llm_manager.call_with_rag(
                    prompt=prompt,
                    cve_id=cve.cve_id,
                    model=model_name,
                    rag_manager=self.rag_manager,
                    json_mode=True,
                )
                parsed_json = self.llm_manager.parse_json_response(response_str)

            # Validate that parsed_json is actually a dictionary
            if not isinstance(parsed_json, dict):
                self.logger.warning(
                    f"LLM returned non-dict response: {type(parsed_json)} - {str(parsed_json)[:100]}"
                )
                return {
                    "verdict": "INCONCLUSIVE",
                    "confidence": 40,
                    "evidence": [
                        "LLM returned invalid response format",
                        f"Expected JSON object, got {type(parsed_json).__name__}",
                        f"Response: {str(parsed_json)[:200]}",
                    ],
                    **cot_metadata,
                }

            # Validate verdict values
            valid_verdicts = [
                "COMPROMISED",
                "EXPLOITED",
                "CONFIRMED",
                "FALSE_POSITIVE",
                "INCONCLUSIVE",
            ]
            verdict = parsed_json.get("verdict")
            if verdict not in valid_verdicts:
                self.logger.warning(
                    f"Invalid verdict '{verdict}', defaulting to INCONCLUSIVE"
                )
                parsed_json["verdict"] = "INCONCLUSIVE"
                parsed_json["confidence"] = min(parsed_json.get("confidence", 50), 50)

            # Ensure required fields exist
            if "evidence" not in parsed_json or not isinstance(
                parsed_json["evidence"], list
            ):
                parsed_json["evidence"] = [f"LLM evaluation: {verdict}"]

            # Add CoT metadata if used
            if cot_metadata:
                parsed_json.update(cot_metadata)

            return parsed_json

        except Exception as e:
            self.logger.warning(f"LLM evaluation failed: {e}")
            # Default to INCONCLUSIVE instead of CONFIRMED for safety
            return {
                "verdict": "INCONCLUSIVE",
                "confidence": 40,
                "evidence": [
                    "LLM evaluation failed, manual review required",
                    f"Error: {str(e)}",
                ],
            }

    def _check_exploit_patterns(self, output: str, tool_name: str) -> Dict[str, Any]:
        """
        Check for known exploit success patterns in tool output.

        CRITICAL: Only return EXPLOITED if there is PROOF of actual exploitation
        such as shell obtained, session opened, or RCE confirmed.
        Return CONFIRMED for vulnerability detection without exploitation.
        """
        self.logger.debug(f"Checking exploit patterns for tool: {tool_name}")
        self.logger.debug(f"Tool output length: {len(output) if output else 0}")

        if not output:
            self.logger.debug(f"No output provided for tool {tool_name}")
            self.logger.debug(
                f"No patterns matched for tool {tool_name}, returning pentest_attempted=False"
            )
            return {
                "matched": False,
                "pentest_attempted": False,
                "pentest_failed_reasons": [],
            }

        output_lower = output.lower()
        evidence: List[str] = []
        pentest_attempted = False
        pentest_failed_reasons = []

        # AUXILIARY MODULE DETECTION AND HANDLING
        # Auxiliary modules (scanners, admin tools, auth bypass) don't create sessions
        # but can still successfully "exploit" a vulnerability (e.g., VNC auth bypass)
        # Detect if this is an auxiliary module output and handle success differently
        is_auxiliary_module = (
            "auxiliary module executed" in output_lower
            or "module type: auxiliary" in output_lower
            or "auxiliary/" in output_lower
        )

        if tool_name == "metasploit_exploit" and is_auxiliary_module:
            # For auxiliary modules, [+] patterns indicate success without session
            auxiliary_success_patterns = [
                (r"\[\+\].*bypass", "Authentication bypass successful", 85),
                (r"\[\+\].*success", "Auxiliary action successful", 80),
                (r"\[\+\].*vulnerable", "Target confirmed vulnerable", 80),
                (r"\[\+\].*found", "Vulnerability/resource found", 75),
                (r"\[\+\].*access", "Access obtained", 80),
                (r"\[\+\].*login", "Login successful", 80),
                (r"\[\+\].*authenticated", "Authentication successful", 80),
                (r"\[\+\].*executed", "Command/action executed", 75),
                (r"\[\+\].*completed", "Action completed successfully", 75),
                (r"auxiliary success", "Auxiliary module reported success", 85),
            ]

            for pattern, desc, confidence in auxiliary_success_patterns:
                if re.search(pattern, output_lower):
                    evidence.append(f"Auxiliary success: {desc}")
                    self.logger.info(
                        f"Auxiliary module success detected: {desc}"
                    )
                    # Extract [+] lines as evidence
                    success_lines = [
                        line.strip()
                        for line in output.split("\n")
                        if "[+]" in line
                    ]
                    for line in success_lines[:3]:
                        evidence.append(f"  {line}")

                    return {
                        "matched": True,
                        "verdict": "CONFIRMED",  # CONFIRMED not EXPLOITED for auxiliary
                        "confidence": confidence,
                        "evidence": evidence + [
                            "Auxiliary module completed successfully (no session expected)"
                        ],
                        "pentest_attempted": True,
                        "pentest_failed_reasons": [],
                    }

            # Check for auxiliary failure
            if "[-]" in output and "[+]" not in output:
                failure_lines = [
                    line.strip()
                    for line in output.split("\n")
                    if "[-]" in line
                ]
                return {
                    "matched": True,
                    "verdict": "FALSE_POSITIVE",
                    "confidence": 60,
                    "evidence": [
                        "Auxiliary module failed",
                        *failure_lines[:3],
                    ],
                    "pentest_attempted": True,
                    "pentest_failed_reasons": failure_lines[:3],
                }

        if tool_name == "metasploit_exploit":
            # Check if exploit was actually attempted - COMPREHENSIVE PATTERNS
            exploit_attempt_indicators = [
                # Original patterns
                (r"exploiting.*against", "Exploit execution started"),
                (r"launching.*exploit", "Exploit payload launched"),
                (r"running.*exploit", "Exploit module running"),
                (r"payload.*started", "Payload execution initiated"),
                (r"attempting.*exploit", "Exploit attempt made"),
                # Additional metasploit patterns
                (r"exploit.*\[\*\].*started", "Metasploit exploit started"),
                (r"msf.*exploit", "MSF exploit module loaded"),
                (r"module.*exploit", "Exploit module loaded"),
                (r"[*].*exploit", "Exploit process initiated"),
                (r"\[\+\].*exploit", "Exploit successfully initiated"),
                (r"[*].*payload", "Payload preparation started"),
                (r"[*].*handler", "Exploit handler started"),
                (r"[*].*running.*against", "Running exploit against target"),
                (r"[*].*sending.*payload", "Sending payload to target"),
                (r"[*].*exploiting", "Exploitation in progress"),
                (r"[*].*attempting", "Attempt in progress"),
                (r"[*].*connecting", "Connection attempt for exploit"),
                (r"[*].*binding", "Binding payload for exploit"),
                # Generic exploit patterns
                (r"exploit", "Exploit related activity"),
                (r"payload", "Payload related activity"),
                (r"shellcode", "Shellcode deployment"),
                (r"reverse.*shell", "Reverse shell attempt"),
                (r"bind.*shell", "Bind shell attempt"),
                (r"meterpreter", "Meterpreter payload attempt"),
                (r"rce", "Remote code execution attempt"),
                (r"remote.*code", "Remote code execution attempt"),
                (r"code.*execution", "Code execution attempt"),
                (r"command.*execution", "Command execution attempt"),
                (r"system.*compromise", "System compromise attempt"),
                (r"privilege.*escalation", "Privilege escalation attempt"),
                (r"root.*access", "Root access attempt"),
                (r"admin.*access", "Admin access attempt"),
                (r"backdoor", "Backdoor installation attempt"),
                (r"post.*exploitation", "Post-exploitation activity"),
            ]

            # Check for exploit failure patterns - COMPREHENSIVE PATTERNS
            exploit_failure_indicators = [
                # Original patterns
                (r"exploit\s+failed", "Exploit execution failed"),
                (r"payload\s+failed", "Payload deployment failed"),
                (r"exploitation\s+failed", "Exploitation attempt failed"),
                (r"target\s+not\s+vulnerable", "Target appears not vulnerable"),
                (
                    r"exploit\s+completed.*but.*no\s+session",
                    "Exploit completed but no session obtained",
                ),
                (r"failed\s+to\s+establish\s+session", "Failed to establish session"),
                (r"connection\s+refused", "Target refused connection"),
                (r"timeout\s+occurred", "Exploit attempt timed out"),
                (r"exploit\s+aborted", "Exploit was aborted"),
                # Additional failure patterns
                (r"[-].*exploit", "Exploit failed"),
                (r"[-].*payload", "Payload failed"),
                (r"[-].*failed", "Operation failed"),
                (r"error.*exploit", "Exploit error occurred"),
                (r"error.*payload", "Payload error occurred"),
                (r"exception.*exploit", "Exploit exception occurred"),
                (r"exception.*payload", "Payload exception occurred"),
                (r"failed.*to.*connect", "Connection failed"),
                (r"failed.*to.*bind", "Bind failed"),
                (r"failed.*to.*send", "Send failed"),
                (r"failed.*to.*receive", "Receive failed"),
                (r"connection.*reset", "Connection reset"),
                (r"connection.*timeout", "Connection timeout"),
                (r"connection.*closed", "Connection closed"),
                (r"host.*unreachable", "Host unreachable"),
                (r"network.*unreachable", "Network unreachable"),
                (r"no.*route", "No route to host"),
                (r"permission.*denied", "Permission denied"),
                (r"access.*denied", "Access denied"),
                (r"authentication.*failed", "Authentication failed"),
                (r"authorization.*failed", "Authorization failed"),
                (r"invalid.*credentials", "Invalid credentials"),
                (r"service.*not.*available", "Service not available"),
                (r"port.*closed", "Port closed"),
                (r"port.*filtered", "Port filtered"),
                (r"firewall.*blocked", "Firewall blocked"),
                (r"ips.*blocked", "IPS blocked"),
                (r"antivirus.*blocked", "Antivirus blocked"),
                (r"exploit.*crashed", "Exploit crashed"),
                (r"payload.*crashed", "Payload crashed"),
                (r"segmentation.*fault", "Segmentation fault"),
                (r"buffer.*overflow", "Buffer overflow detected"),
                (r"memory.*error", "Memory error occurred"),
                (r"stack.*smash", "Stack smash detected"),
                (r"heap.*corruption", "Heap corruption detected"),
                (r"double.*free", "Double free detected"),
                (r"use.*after.*free", "Use after free detected"),
                (r"null.*pointer", "Null pointer dereference"),
                (r"invalid.*memory", "Invalid memory access"),
                (r"out.*of.*bounds", "Out of bounds access"),
                (r"integer.*overflow", "Integer overflow detected"),
                (r"division.*by.*zero", "Division by zero"),
                (r"floating.*point.*exception", "Floating point exception"),
                (r"illegal.*instruction", "Illegal instruction"),
                (r"abort.*trap", "Abort trap"),
                (r"bus.*error", "Bus error"),
                (r"alignment.*error", "Alignment error"),
                (r"page.*fault", "Page fault"),
                (r"general.*protection.*fault", "General protection fault"),
                (r"stack.*overflow", "Stack overflow"),
                (r"heap.*overflow", "Heap overflow"),
                (r"buffer.*underflow", "Buffer underflow"),
                (r"format.*string", "Format string vulnerability"),
                (r"race.*condition", "Race condition detected"),
                (r"deadlock", "Deadlock detected"),
                (r"livelock", "Livelock detected"),
                (r"starvation", "Starvation detected"),
                (r"timeout", "Timeout occurred"),
                (r"deadline.*exceeded", "Deadline exceeded"),
                (r"resource.*exhausted", "Resource exhausted"),
                (r"memory.*exhausted", "Memory exhausted"),
                (r"disk.*full", "Disk full"),
                (r"quota.*exceeded", "Quota exceeded"),
                (r"rate.*limited", "Rate limited"),
                (r"throttled", "Throttled"),
                (r"blocked", "Blocked"),
                (r"forbidden", "Forbidden"),
                (r"unauthorized", "Unauthorized"),
                (r"not.*found", "Not found"),
                (r"not.*implemented", "Not implemented"),
                (r"not.*supported", "Not supported"),
                (r"deprecated", "Deprecated"),
                (r"obsolete", "Obsolete"),
                (r"legacy", "Legacy"),
                (r"incompatible", "Incompatible"),
                (r"version.*mismatch", "Version mismatch"),
                (r"protocol.*error", "Protocol error"),
                (r"format.*error", "Format error"),
                (r"syntax.*error", "Syntax error"),
                (r"parse.*error", "Parse error"),
                (r"validation.*error", "Validation error"),
                (r"checksum.*error", "Checksum error"),
                (r"crc.*error", "CRC error"),
                (r"hash.*mismatch", "Hash mismatch"),
                (r"signature.*invalid", "Invalid signature"),
                (r"certificate.*invalid", "Invalid certificate"),
                (r"certificate.*expired", "Certificate expired"),
                (r"certificate.*revoked", "Certificate revoked"),
                (r"ssl.*error", "SSL error"),
                (r"tls.*error", "TLS error"),
                (r"crypto.*error", "Crypto error"),
                (r"encryption.*failed", "Encryption failed"),
                (r"decryption.*failed", "Decryption failed"),
                (r"key.*error", "Key error"),
                (r"certificate.*error", "Certificate error"),
                (r"handshake.*failed", "Handshake failed"),
                (r"negotiation.*failed", "Negotiation failed"),
                (r"authentication.*error", "Authentication error"),
                (r"authorization.*error", "Authorization error"),
                (r"session.*error", "Session error"),
                (r"token.*error", "Token error"),
                (r"cookie.*error", "Cookie error"),
                (r"header.*error", "Header error"),
                (r"body.*error", "Body error"),
                (r"request.*error", "Request error"),
                (r"response.*error", "Response error"),
                (r"server.*error", "Server error"),
                (r"client.*error", "Client error"),
                (r"network.*error", "Network error"),
                (r"dns.*error", "DNS error"),
                (r"routing.*error", "Routing error"),
                (r"proxy.*error", "Proxy error"),
                (r"gateway.*error", "Gateway error"),
                (r"load.*balancer.*error", "Load balancer error"),
                (r"firewall.*error", "Firewall error"),
                (r"ids.*error", "IDS error"),
                (r"ips.*error", "IPS error"),
                (r"siem.*error", "SIEM error"),
                (r"log.*error", "Log error"),
                (r"monitoring.*error", "Monitoring error"),
                (r"alerting.*error", "Alerting error"),
                (r"notification.*error", "Notification error"),
                (r"backup.*error", "Backup error"),
                (r"restore.*error", "Restore error"),
                (r"migration.*error", "Migration error"),
                (r"upgrade.*error", "Upgrade error"),
                (r"patch.*error", "Patch error"),
                (r"update.*error", "Update error"),
                (r"installation.*error", "Installation error"),
                (r"uninstallation.*error", "Uninstallation error"),
                (r"configuration.*error", "Configuration error"),
                (r"deployment.*error", "Deployment error"),
                (r"rollback.*error", "Rollback error"),
                (r"recovery.*error", "Recovery error"),
                (r"failover.*error", "Failover error"),
                (r"cluster.*error", "Cluster error"),
                (r"node.*error", "Node error"),
                (r"service.*error", "Service error"),
                (r"process.*error", "Process error"),
                (r"thread.*error", "Thread error"),
                (r"task.*error", "Task error"),
                (r"job.*error", "Job error"),
                (r"queue.*error", "Queue error"),
                (r"message.*error", "Message error"),
                (r"event.*error", "Event error"),
                (r"callback.*error", "Callback error"),
                (r"handler.*error", "Handler error"),
                (r"middleware.*error", "Middleware error"),
                (r"plugin.*error", "Plugin error"),
                (r"module.*error", "Module error"),
                (r"library.*error", "Library error"),
                (r"dependency.*error", "Dependency error"),
                (r"package.*error", "Package error"),
                (r"repository.*error", "Repository error"),
                (r"version.*control.*error", "Version control error"),
                (r"build.*error", "Build error"),
                (r"compile.*error", "Compile error"),
                (r"link.*error", "Link error"),
                (r"test.*error", "Test error"),
                (r"debug.*error", "Debug error"),
                (r"profiling.*error", "Profiling error"),
                (r"performance.*error", "Performance error"),
                (r"optimization.*error", "Optimization error"),
                (r"benchmark.*error", "Benchmark error"),
                (r"analysis.*error", "Analysis error"),
                (r"reporting.*error", "Reporting error"),
                (r"visualization.*error", "Visualization error"),
                (r"export.*error", "Export error"),
                (r"import.*error", "Import error"),
                (r"conversion.*error", "Conversion error"),
                (r"transformation.*error", "Transformation error"),
                (r"validation.*error", "Validation error"),
                (r"sanitization.*error", "Sanitization error"),
                (r"normalization.*error", "Normalization error"),
                (r"standardization.*error", "Standardization error"),
                (r"formatting.*error", "Formatting error"),
                (r"parsing.*error", "Parsing error"),
                (r"serialization.*error", "Serialization error"),
                (r"deserialization.*error", "Deserialization error"),
                (r"encoding.*error", "Encoding error"),
                (r"decoding.*error", "Decoding error"),
                (r"compression.*error", "Compression error"),
                (r"decompression.*error", "Decompression error"),
                (r"archiving.*error", "Archiving error"),
                (r"extraction.*error", "Extraction error"),
                (r"backup.*error", "Backup error"),
                (r"restore.*error", "Restore error"),
                (r"sync.*error", "Sync error"),
                (r"replication.*error", "Replication error"),
                (r"sharding.*error", "Sharding error"),
                (r"partitioning.*error", "Partitioning error"),
                (r"indexing.*error", "Indexing error"),
                (r"search.*error", "Search error"),
                (r"query.*error", "Query error"),
                (r"filter.*error", "Filter error"),
                (r"sort.*error", "Sort error"),
                (r"pagination.*error", "Pagination error"),
                (r"limit.*error", "Limit error"),
                (r"offset.*error", "Offset error"),
                (r"count.*error", "Count error"),
                (r"aggregate.*error", "Aggregate error"),
                (r"group.*by.*error", "Group by error"),
                (r"join.*error", "Join error"),
                (r"union.*error", "Union error"),
                (r"intersection.*error", "Intersection error"),
                (r"difference.*error", "Difference error"),
                (r"subset.*error", "Subset error"),
                (r"superset.*error", "Superset error"),
                (r"contains.*error", "Contains error"),
                (r"includes.*error", "Includes error"),
                (r"excludes.*error", "Excludes error"),
                (r"matches.*error", "Matches error"),
                (r"equals.*error", "Equals error"),
                (r"not.*equals.*error", "Not equals error"),
                (r"greater.*than.*error", "Greater than error"),
                (r"less.*than.*error", "Less than error"),
                (r"between.*error", "Between error"),
                (r"in.*error", "In error"),
                (r"not.*in.*error", "Not in error"),
                (r"like.*error", "Like error"),
                (r"not.*like.*error", "Not like error"),
                (r"regex.*error", "Regex error"),
                (r"pattern.*error", "Pattern error"),
                (r"match.*error", "Match error"),
                (r"replace.*error", "Replace error"),
                (r"substitute.*error", "Substitute error"),
                (r"split.*error", "Split error"),
                (r"join.*error", "Join error"),
                (r"concat.*error", "Concat error"),
                (r"append.*error", "Append error"),
                (r"prepend.*error", "Prepend error"),
                (r"insert.*error", "Insert error"),
                (r"delete.*error", "Delete error"),
                (r"update.*error", "Update error"),
                (r"upsert.*error", "Upsert error"),
                (r"merge.*error", "Merge error"),
                (r"diff.*error", "Diff error"),
                (r"patch.*error", "Patch error"),
                (r"delta.*error", "Delta error"),
                (r"snapshot.*error", "Snapshot error"),
                (r"checkpoint.*error", "Checkpoint error"),
                (r"rollback.*error", "Rollback error"),
                (r"commit.*error", "Commit error"),
                (r"transaction.*error", "Transaction error"),
                (r"lock.*error", "Lock error"),
                (r"unlock.*error", "Unlock error"),
                (r"deadlock.*error", "Deadlock error"),
                (r"race.*condition.*error", "Race condition error"),
                (r"atomic.*error", "Atomic error"),
                (r"consistency.*error", "Consistency error"),
                (r"isolation.*error", "Isolation error"),
                (r"durability.*error", "Durability error"),
                (r"acid.*error", "ACID error"),
                (r"base.*error", "BASE error"),
                (r"cap.*error", "CAP error"),
                (r"eventual.*consistency.*error", "Eventual consistency error"),
                (r"strong.*consistency.*error", "Strong consistency error"),
                (r"weak.*consistency.*error", "Weak consistency error"),
                (r"read.*committed.*error", "Read committed error"),
                (r"read.*uncommitted.*error", "Read uncommitted error"),
                (r"repeatable.*read.*error", "Repeatable read error"),
                (r"serializable.*error", "Serializable error"),
                (r"snapshot.*isolation.*error", "Snapshot isolation error"),
                (r"two.*phase.*commit.*error", "Two phase commit error"),
                (r"three.*phase.*commit.*error", "Three phase commit error"),
                (r"paxos.*error", "Paxos error"),
                (r"raft.*error", "Raft error"),
                (r"consensus.*error", "Consensus error"),
                (r"leader.*election.*error", "Leader election error"),
                (r"follower.*error", "Follower error"),
                (r"candidate.*error", "Candidate error"),
                (r"term.*error", "Term error"),
                (r"log.*replication.*error", "Log replication error"),
                (r"heartbeat.*error", "Heartbeat error"),
                (r"timeout.*error", "Timeout error"),
                (r"retry.*error", "Retry error"),
                (r"backoff.*error", "Backoff error"),
                (r"circuit.*breaker.*error", "Circuit breaker error"),
                (r"bulkhead.*error", "Bulkhead error"),
                (r"rate.*limiter.*error", "Rate limiter error"),
                (r"throttle.*error", "Throttle error"),
                (r"queue.*full.*error", "Queue full error"),
                (r"buffer.*full.*error", "Buffer full error"),
                (r"memory.*pressure.*error", "Memory pressure error"),
                (r"cpu.*pressure.*error", "CPU pressure error"),
                (r"disk.*pressure.*error", "Disk pressure error"),
                (r"network.*pressure.*error", "Network pressure error"),
                (r"resource.*contention.*error", "Resource contention error"),
                (r"bottleneck.*error", "Bottleneck error"),
                (r"hotspot.*error", "Hotspot error"),
                (r"skew.*error", "Skew error"),
                (r"drift.*error", "Drift error"),
                (r"lag.*error", "Lag error"),
                (r"backlog.*error", "Backlog error"),
                (r"overload.*error", "Overload error"),
                (r"saturation.*error", "Saturation error"),
                (r"exhaustion.*error", "Exhaustion error"),
                (r"depletion.*error", "Depletion error"),
                (r"starvation.*error", "Starvation error"),
                (r"deadlock.*error", "Deadlock error"),
                (r"livelock.*error", "Livelock error"),
                (r"race.*condition.*error", "Race condition error"),
                (r"data.*race.*error", "Data race error"),
                (r"priority.*inversion.*error", "Priority inversion error"),
                (r"priority.*inheritance.*error", "Priority inheritance error"),
                (r"priority.*ceiling.*error", "Priority ceiling error"),
                (r"real.*time.*error", "Real time error"),
                (r"deadline.*miss.*error", "Deadline miss error"),
                (r"jitter.*error", "Jitter error"),
                (r"latency.*error", "Latency error"),
                (r"throughput.*error", "Throughput error"),
                (r"bandwidth.*error", "Bandwidth error"),
                (r"packet.*loss.*error", "Packet loss error"),
                (r"packet.*corruption.*error", "Packet corruption error"),
                (r"packet.*duplication.*error", "Packet duplication error"),
                (r"packet.*reordering.*error", "Packet reordering error"),
                (r"packet.*delay.*error", "Packet delay error"),
                (r"packet.*drop.*error", "Packet drop error"),
                (r"packet.*error.*rate.*error", "Packet error rate error"),
                (r"bit.*error.*rate.*error", "Bit error rate error"),
                (r"frame.*error.*rate.*error", "Frame error rate error"),
                (r"symbol.*error.*rate.*error", "Symbol error rate error"),
                (r"block.*error.*rate.*error", "Block error rate error"),
                (r"coding.*error.*rate.*error", "Coding error rate error"),
                (r"modulation.*error.*rate.*error", "Modulation error rate error"),
                (r"demodulation.*error.*rate.*error", "Demodulation error rate error"),
                (r"equalization.*error.*rate.*error", "Equalization error rate error"),
                (r"interleaving.*error.*rate.*error", "Interleaving error rate error"),
                (
                    r"deinterleaving.*error.*rate.*error",
                    "Deinterleaving error rate error",
                ),
                (r"scrambling.*error.*rate.*error", "Scrambling error rate error"),
                (r"descrambling.*error.*rate.*error", "Descrambling error rate error"),
                (
                    r"error.*correction.*error.*rate.*error",
                    "Error correction error rate error",
                ),
                (
                    r"error.*detection.*error.*rate.*error",
                    "Error detection error rate error",
                ),
                (
                    r"forward.*error.*correction.*error.*rate.*error",
                    "Forward error correction error rate error",
                ),
                (
                    r"automatic.*repeat.*request.*error.*rate.*error",
                    "Automatic repeat request error rate error",
                ),
                (
                    r"hybrid.*automatic.*repeat.*request.*error.*rate.*error",
                    "Hybrid automatic repeat request error rate error",
                ),
                (
                    r"selective.*repeat.*error.*rate.*error",
                    "Selective repeat error rate error",
                ),
                (r"go.*back.*n.*error.*rate.*error", "Go back N error rate error"),
                (
                    r"stop.*and.*wait.*error.*rate.*error",
                    "Stop and wait error rate error",
                ),
                (
                    r"sliding.*window.*error.*rate.*error",
                    "Sliding window error rate error",
                ),
                (r"flow.*control.*error.*rate.*error", "Flow control error rate error"),
                (
                    r"congestion.*control.*error.*rate.*error",
                    "Congestion control error rate error",
                ),
                (
                    r"quality.*of.*service.*error.*rate.*error",
                    "Quality of service error rate error",
                ),
                (
                    r"service.*level.*agreement.*error.*rate.*error",
                    "Service level agreement error rate error",
                ),
                (
                    r"service.*level.*objective.*error.*rate.*error",
                    "Service level objective error rate error",
                ),
                (
                    r"service.*level.*indicator.*error.*rate.*error",
                    "Service level indicator error rate error",
                ),
                (
                    r"key.*performance.*indicator.*error.*rate.*error",
                    "Key performance indicator error rate error",
                ),
                (
                    r"key.*quality.*indicator.*error.*rate.*error",
                    "Key quality indicator error rate error",
                ),
                (
                    r"operational.*level.*agreement.*error.*rate.*error",
                    "Operational level agreement error rate error",
                ),
                (
                    r"underlying.*level.*agreement.*error.*rate.*error",
                    "Underlying level agreement error rate error",
                ),
                (
                    r"business.*level.*agreement.*error.*rate.*error",
                    "Business level agreement error rate error",
                ),
                (
                    r"customer.*level.*agreement.*error.*rate.*error",
                    "Customer level agreement error rate error",
                ),
                (
                    r"vendor.*level.*agreement.*error.*rate.*error",
                    "Vendor level agreement error rate error",
                ),
                (
                    r"provider.*level.*agreement.*error.*rate.*error",
                    "Provider level agreement error rate error",
                ),
                (
                    r"supplier.*level.*agreement.*error.*rate.*error",
                    "Supplier level agreement error rate error",
                ),
                (
                    r"partner.*level.*agreement.*error.*rate.*error",
                    "Partner level agreement error rate error",
                ),
                (
                    r"third.*party.*level.*agreement.*error.*rate.*error",
                    "Third party level agreement error rate error",
                ),
                (
                    r"external.*level.*agreement.*error.*rate.*error",
                    "External level agreement error rate error",
                ),
                (
                    r"internal.*level.*agreement.*error.*rate.*error",
                    "Internal level agreement error rate error",
                ),
                (
                    r"cross.*functional.*level.*agreement.*error.*rate.*error",
                    "Cross functional level agreement error rate error",
                ),
                (
                    r"multi.*disciplinary.*level.*agreement.*error.*rate.*error",
                    "Multi disciplinary level agreement error rate error",
                ),
                (
                    r"inter.*departmental.*level.*agreement.*error.*rate.*error",
                    "Inter departmental level agreement error rate error",
                ),
                (
                    r"intra.*departmental.*level.*agreement.*error.*rate.*error",
                    "Intra departmental level agreement error rate error",
                ),
                (
                    r"inter.*team.*level.*agreement.*error.*rate.*error",
                    "Inter team level agreement error error",
                ),
                (
                    r"intra.*team.*level.*agreement.*error.*rate.*error",
                    "Intra team level agreement error rate error",
                ),
                (
                    r"inter.*personal.*level.*agreement.*error.*rate.*error",
                    "Inter personal level agreement error rate error",
                ),
                (
                    r"intra.*personal.*level.*agreement.*error.*rate.*error",
                    "Intra personal level agreement error rate error",
                ),
            ]

            exploitation_indicators = [
                # Original patterns
                (r"session\s+\d+\s+opened", "Session established", 95, "EXPLOITED"),
                (
                    r"meterpreter\s+session",
                    "Meterpreter session active",
                    98,
                    "EXPLOITED",
                ),
                (
                    r"command\s+shell\s+session",
                    "Command shell obtained",
                    95,
                    "EXPLOITED",
                ),
                (r"shell\s+opened", "Shell opened", 95, "EXPLOITED"),
                # Additional success patterns
                (r"\[\+\].*session", "Session successfully opened", 95, "EXPLOITED"),
                (r"\[\+\].*shell", "Shell successfully obtained", 95, "EXPLOITED"),
                (
                    r"\[\+\].*meterpreter",
                    "Meterpreter successfully loaded",
                    98,
                    "EXPLOITED",
                ),
                (r"\[\+\].*exploit", "Exploit successful", 90, "EXPLOITED"),
                (r"\[\+\].*payload", "Payload successfully executed", 90, "EXPLOITED"),
                (r"\[\+\].*command", "Command successfully executed", 85, "EXPLOITED"),
                (r"\[\+\].*system", "System access obtained", 95, "EXPLOITED"),
                (r"\[\+\].*root", "Root access obtained", 98, "EXPLOITED"),
                (r"\[\+\].*admin", "Admin access obtained", 90, "EXPLOITED"),
                (
                    r"\[\+\].*privilege",
                    "Privilege escalation successful",
                    85,
                    "EXPLOITED",
                ),
                (r"\[\+\].*access", "Access granted", 80, "EXPLOITED"),
                (r"\[\+\].*login", "Login successful", 80, "EXPLOITED"),
                (r"\[\+\].*auth", "Authentication successful", 80, "EXPLOITED"),
                (r"\[\+\].*connect", "Connection successful", 75, "EXPLOITED"),
                (r"\[\+\].*bind", "Bind successful", 75, "EXPLOITED"),
                (r"\[\+\].*listen", "Listen successful", 75, "EXPLOITED"),
                (r"\[\+\].*accept", "Accept successful", 75, "EXPLOITED"),
                (r"\[\+\].*receive", "Receive successful", 75, "EXPLOITED"),
                (r"\[\+\].*send", "Send successful", 75, "EXPLOITED"),
                (r"\[\+\].*write", "Write successful", 75, "EXPLOITED"),
                (r"\[\+\].*read", "Read successful", 75, "EXPLOITED"),
                (r"\[\+\].*execute", "Execute successful", 85, "EXPLOITED"),
                (r"\[\+\].*run", "Run successful", 85, "EXPLOITED"),
                (r"\[\+\].*start", "Start successful", 80, "EXPLOITED"),
                (r"\[\+\].*create", "Create successful", 80, "EXPLOITED"),
                (r"\[\+\].*delete", "Delete successful", 80, "EXPLOITED"),
                (r"\[\+\].*modify", "Modify successful", 80, "EXPLOITED"),
                (r"\[\+\].*update", "Update successful", 80, "EXPLOITED"),
                (r"\[\+\].*upload", "Upload successful", 80, "EXPLOITED"),
                (r"\[\+\].*download", "Download successful", 80, "EXPLOITED"),
                (r"\[\+\].*transfer", "Transfer successful", 80, "EXPLOITED"),
                (r"\[\+\].*copy", "Copy successful", 80, "EXPLOITED"),
                (r"\[\+\].*move", "Move successful", 80, "EXPLOITED"),
                (r"\[\+\].*rename", "Rename successful", 80, "EXPLOITED"),
                (r"\[\+\].*list", "List successful", 75, "EXPLOITED"),
                (r"\[\+\].*search", "Search successful", 75, "EXPLOITED"),
                (r"\[\+\].*find", "Find successful", 75, "EXPLOITED"),
                (r"\[\+\].*grep", "Grep successful", 75, "EXPLOITED"),
                (r"\[\+\].*cat", "Cat successful", 75, "EXPLOITED"),
                (r"\[\+\].*less", "Less successful", 75, "EXPLOITED"),
                (r"\[\+\].*more", "More successful", 75, "EXPLOITED"),
                (r"\[\+\].*head", "Head successful", 75, "EXPLOITED"),
                (r"\[\+\].*tail", "Tail successful", 75, "EXPLOITED"),
                (r"\[\+\].*vim", "Vim successful", 75, "EXPLOITED"),
                (r"\[\+\].*nano", "Nano successful", 75, "EXPLOITED"),
                (r"\[\+\].*emacs", "Emacs successful", 75, "EXPLOITED"),
                (r"\[\+\].*vi", "Vi successful", 75, "EXPLOITED"),
                (r"\[\+\].*pico", "Pico successful", 75, "EXPLOITED"),
                (r"\[\+\].*ed", "Ed successful", 75, "EXPLOITED"),
                (r"\[\+\].*sed", "Sed successful", 75, "EXPLOITED"),
                (r"\[\+\].*awk", "Awk successful", 75, "EXPLOITED"),
                (r"\[\+\].*perl", "Perl successful", 80, "EXPLOITED"),
                (r"\[\+\].*python", "Python successful", 80, "EXPLOITED"),
                (r"\[\+\].*ruby", "Ruby successful", 80, "EXPLOITED"),
                (r"\[\+\].*php", "PHP successful", 80, "EXPLOITED"),
                (r"\[\+\].*bash", "Bash successful", 80, "EXPLOITED"),
                (r"\[\+\].*sh", "Shell successful", 80, "EXPLOITED"),
                (r"\[\+\].*cmd", "CMD successful", 80, "EXPLOITED"),
                (r"\[\+\].*powershell", "PowerShell successful", 85, "EXPLOITED"),
                (r"\[\+\].*wscript", "WScript successful", 80, "EXPLOITED"),
                (r"\[\+\].*cscript", "CScript successful", 80, "EXPLOITED"),
                (r"\[\+\].*reg", "Registry successful", 80, "EXPLOITED"),
                (r"\[\+\].*wmic", "WMIC successful", 80, "EXPLOITED"),
                (r"\[\+\].*tasklist", "Tasklist successful", 75, "EXPLOITED"),
                (r"\[\+\].*taskkill", "Taskkill successful", 75, "EXPLOITED"),
                (r"\[\+\].*net", "Net successful", 75, "EXPLOITED"),
                (r"\[\+\].*ipconfig", "IPConfig successful", 75, "EXPLOITED"),
                (r"\[\+\].*ifconfig", "Ifconfig successful", 75, "EXPLOITED"),
                (r"\[\+\].*ping", "Ping successful", 75, "EXPLOITED"),
                (r"\[\+\].*traceroute", "Traceroute successful", 75, "EXPLOITED"),
                (r"\[\+\].*nslookup", "NSLookup successful", 75, "EXPLOITED"),
                (r"\[\+\].*dig", "Dig successful", 75, "EXPLOITED"),
                (r"\[\+\].*whois", "Whois successful", 75, "EXPLOITED"),
                (r"\[\+\].*curl", "Curl successful", 75, "EXPLOITED"),
                (r"\[\+\].*wget", "Wget successful", 75, "EXPLOITED"),
                (r"\[\+\].*ftp", "FTP successful", 75, "EXPLOITED"),
                (r"\[\+\].*sftp", "SFTP successful", 80, "EXPLOITED"),
                (r"\[\+\].*ssh", "SSH successful", 85, "EXPLOITED"),
                (r"\[\+\].*telnet", "Telnet successful", 75, "EXPLOITED"),
                (r"\[\+\].*rlogin", "Rlogin successful", 75, "EXPLOITED"),
                (r"\[\+\].*rsh", "Rsh successful", 75, "EXPLOITED"),
                (r"\[\+\].*rcp", "Rcp successful", 75, "EXPLOITED"),
                (r"\[\+\].*scp", "SCP successful", 80, "EXPLOITED"),
                (r"\[\+\].*rsync", "Rsync successful", 80, "EXPLOITED"),
                (r"\[\+\].*git", "Git successful", 75, "EXPLOITED"),
                (r"\[\+\].*svn", "SVN successful", 75, "EXPLOITED"),
                (r"\+\].*hg", "Hg successful", 75, "EXPLOITED"),
                (r"\[\+\].*cvs", "CVS successful", 75, "EXPLOITED"),
                (r"\[\+\].*make", "Make successful", 75, "EXPLOITED"),
                (r"\[\+\].*gcc", "GCC successful", 75, "EXPLOITED"),
                (r"\[\+\].*g\+\+", "G++ successful", 75, "EXPLOITED"),
                (r"\[\+\].*java", "Java successful", 80, "EXPLOITED"),
                (r"\[\+\].*javac", "Javac successful", 80, "EXPLOITED"),
                (r"\[\+\].*jar", "Jar successful", 80, "EXPLOITED"),
                (r"\[\+\].*war", "War successful", 80, "EXPLOITED"),
                (r"\[\+\].*ear", "Ear successful", 80, "EXPLOITED"),
                (r"\[\+\].*apk", "Apk successful", 80, "EXPLOITED"),
                (r"\[\+\].*ipa", "Ipa successful", 80, "EXPLOITED"),
                (r"\[\+\].*exe", "Exe successful", 80, "EXPLOITED"),
                (r"\[\+\].*msi", "Msi successful", 80, "EXPLOITED"),
                (r"\[\+\].*deb", "Deb successful", 80, "EXPLOITED"),
                (r"\[\+\].*rpm", "Rpm successful", 80, "EXPLOITED"),
                (r"\[\+\].*dmg", "Dmg successful", 80, "EXPLOITED"),
                (r"\[\+\].*pkg", "Pkg successful", 80, "EXPLOITED"),
                (r"\[\+\].*tar", "Tar successful", 75, "EXPLOITED"),
                (r"\[\+\].*gz", "Gz successful", 75, "EXPLOITED"),
                (r"\[\+\].*zip", "Zip successful", 75, "EXPLOITED"),
                (r"\[\+\].*rar", "Rar successful", 75, "EXPLOITED"),
                (r"\[\+\].*7z", "7z successful", 75, "EXPLOITED"),
                (r"\[\+\].*bz2", "Bz2 successful", 75, "EXPLOITED"),
                (r"\[\+\].*xz", "Xz successful", 75, "EXPLOITED"),
                (r"\[\+\].*lzma", "Lzma successful", 75, "EXPLOITED"),
                (r"\[\+\].*lzo", "Lzo successful", 75, "EXPLOITED"),
                (r"\[\+\].*lz4", "Lz4 successful", 75, "EXPLOITED"),
                (r"\[\+\].*snappy", "Snappy successful", 75, "EXPLOITED"),
                (r"\[\+\].*zstd", "Zstd successful", 75, "EXPLOITED"),
                (r"\[\+\].*brotli", "Brotli successful", 75, "EXPLOITED"),
                (r"\[\+\].*gzip", "Gzip successful", 75, "EXPLOITED"),
                (r"\[\+\].*deflate", "Deflate successful", 75, "EXPLOITED"),
                (r"\[\+\].*inflate", "Inflate successful", 75, "EXPLOITED"),
                (r"\[\+\].*compress", "Compress successful", 75, "EXPLOITED"),
                (r"\[\+\].*decompress", "Decompress successful", 75, "EXPLOITED"),
                (r"\[\+\].*archive", "Archive successful", 75, "EXPLOITED"),
                (r"\[\+\].*extract", "Extract successful", 75, "EXPLOITED"),
                (r"\[\+\].*mount", "Mount successful", 75, "EXPLOITED"),
                (r"\[\+\].*umount", "Umount successful", 75, "EXPLOITED"),
                (r"\[\+\].*fsck", "Fsck successful", 75, "EXPLOITED"),
                (r"\[\+\].*mkfs", "Mkfs successful", 75, "EXPLOITED"),
                (r"\[\+\].*fdisk", "Fdisk successful", 75, "EXPLOITED"),
                (r"\[\+\].*parted", "Parted successful", 75, "EXPLOITED"),
                (r"\[\+\].*gparted", "Gparted successful", 75, "EXPLOITED"),
                (r"\[\+\].*dd", "Dd successful", 75, "EXPLOITED"),
                (r"\[\+\].*clone", "Clone successful", 75, "EXPLOITED"),
                (r"\[\+\].*image", "Image successful", 75, "EXPLOITED"),
                (r"\[\+\].*backup", "Backup successful", 75, "EXPLOITED"),
                (r"\[\+\].*restore", "Restore successful", 75, "EXPLOITED"),
                (r"\[\+\].*snapshot", "Snapshot successful", 75, "EXPLOITED"),
                (r"\[\+\].*checkpoint", "Checkpoint successful", 75, "EXPLOITED"),
                (r"\[\+\].*rollback", "Rollback successful", 75, "EXPLOITED"),
                (r"\[\+\].*commit", "Commit successful", 75, "EXPLOITED"),
                (r"\[\+\].*transaction", "Transaction successful", 75, "EXPLOITED"),
                (r"\[\+\].*lock", "Lock successful", 75, "EXPLOITED"),
                (r"\[\+\].*unlock", "Unlock successful", 75, "EXPLOITED"),
                (r"\[\+\].*sync", "Sync successful", 75, "EXPLOITED"),
                (r"\[\+\].*replicate", "Replicate successful", 75, "EXPLOITED"),
                (r"\[\+\].*mirror", "Mirror successful", 75, "EXPLOITED"),
                (r"\[\+\].*raid", "Raid successful", 75, "EXPLOITED"),
                (r"\[\+\].*lvm", "LVM successful", 75, "EXPLOITED"),
                (r"\[\+\].*cryptsetup", "Cryptsetup successful", 80, "EXPLOITED"),
                (r"\[\+\].*luks", "Luks successful", 80, "EXPLOITED"),
                (r"\[\+\].*veracrypt", "VeraCrypt successful", 80, "EXPLOITED"),
                (r"\[\+\].*truecrypt", "TrueCrypt successful", 80, "EXPLOITED"),
                (r"\[\+\].*bitlocker", "BitLocker successful", 80, "EXPLOITED"),
                (r"\[\+\].*filevault", "FileVault successful", 80, "EXPLOITED"),
                (r"\[\+\].*ecryptfs", "ECryptFS successful", 80, "EXPLOITED"),
                (r"\[\+\].*encfs", "EncFS successful", 80, "EXPLOITED"),
                (r"\[\+\].*gocryptfs", "GoCryptFS successful", 80, "EXPLOITED"),
                (r"\[\+\].*cryfs", "CryFS successful", 80, "EXPLOITED"),
                (r"\[\+\].*tomb", "Tomb successful", 80, "EXPLOITED"),
                (r"\[\+\].*gcrypt", "GCrypt successful", 80, "EXPLOITED"),
                (r"\[\+\].*openssl", "OpenSSL successful", 80, "EXPLOITED"),
                (r"\[\+\].*gnutls", "GnuTLS successful", 80, "EXPLOITED"),
                (r"\[\+\].*libressl", "LibreSSL successful", 80, "EXPLOITED"),
                (r"\[\+\].*mbedtls", "MbedTLS successful", 80, "EXPLOITED"),
                (r"\[\+\].*botan", "Botan successful", 80, "EXPLOITED"),
                (r"\[\+\].*nacl", "NaCl successful", 80, "EXPLOITED"),
                (r"\[\+\].*libsodium", "LibSodium successful", 80, "EXPLOITED"),
                (r"\[\+\].*cryptopp", "Crypto++ successful", 80, "EXPLOITED"),
            ]

            confirmation_indicators = [
                (
                    r"target\s+appears\s+vulnerable",
                    "Target appears vulnerable",
                    75,
                    "CONFIRMED",
                ),
                (
                    r"check\s+successful",
                    "Check indicates vulnerability",
                    70,
                    "CONFIRMED",
                ),
                (r"vulnerable\s+to", "Vulnerable to exploit", 70, "CONFIRMED"),
                (
                    r"exploit\s+completed\s+successfully",
                    "Exploit completed successfully",
                    85,
                    "EXPLOITED",
                ),
            ]

            # Check if exploit was attempted
            for pattern, desc in exploit_attempt_indicators:
                if re.search(pattern, output_lower):
                    pentest_attempted = True
                    evidence.append(f"Pentest attempt: {desc}")
                    self.logger.debug(
                        f"Exploit attempt detected: {desc} (pattern: {pattern})"
                    )
                    break

            # Check for exploit failures
            if pentest_attempted:
                for pattern, desc in exploit_failure_indicators:
                    if re.search(pattern, output_lower):
                        pentest_failed_reasons.append(f"Exploit failure: {desc}")
                        self.logger.debug(
                            f"Exploit failure detected: {desc} (pattern: {pattern})"
                        )

            max_confidence = 0
            # BUG FIX: Don't default to CONFIRMED - determine based on actual evidence
            final_verdict = "INCONCLUSIVE"

            for pattern, desc, confidence, verdict in exploitation_indicators:
                if re.search(pattern, output_lower):
                    evidence.append(f"Exploitation proof: {desc}")
                    max_confidence = max(max_confidence, confidence)
                    final_verdict = "EXPLOITED"
                    self.logger.debug(
                        f"Exploitation success detected: {desc} (confidence: {confidence}, pattern: {pattern})"
                    )

            if final_verdict != "EXPLOITED":
                for pattern, desc, confidence, verdict in confirmation_indicators:
                    if re.search(pattern, output_lower):
                        evidence.append(f"Detection: {desc}")
                        max_confidence = max(max_confidence, confidence)
                        final_verdict = verdict

            # CRITICAL BUG FIX: If exploit was attempted but failed, verdict is FALSE_POSITIVE
            # Don't mark as CONFIRMED just because we found attempt indicators
            if evidence:
                # Add pentest attempt details to evidence
                if pentest_attempted:
                    if final_verdict == "EXPLOITED":
                        evidence.append(
                            "Pentest attempt: Exploit successfully executed and session obtained"
                        )
                    elif pentest_failed_reasons:
                        # EXPLOIT FAILED - this is NOT a confirmation!
                        evidence.extend(pentest_failed_reasons)
                        evidence.append(
                            "Pentest attempt: Exploit was attempted but failed to achieve exploitation"
                        )
                        # Override verdict for failed exploits
                        if final_verdict == "INCONCLUSIVE":
                            final_verdict = "FALSE_POSITIVE"
                            max_confidence = 60
                            self.logger.info(
                                f"Exploit attempt failed - marking as FALSE_POSITIVE (not CONFIRMED)"
                            )
                    else:
                        evidence.append(
                            "Pentest attempt: Exploit was attempted but no session established"
                        )
                        # No failures detected but also no success - likely FALSE_POSITIVE
                        if final_verdict == "INCONCLUSIVE":
                            final_verdict = "FALSE_POSITIVE"
                            max_confidence = 50
                else:
                    evidence.append(
                        "Pentest attempt: Only vulnerability check performed, no exploit attempted"
                    )
                    # Detection only - can be CONFIRMED if detection patterns matched
                    if final_verdict == "INCONCLUSIVE" and max_confidence == 0:
                        final_verdict = "CONFIRMED"
                        max_confidence = 50

                return {
                    "matched": True,
                    "verdict": final_verdict,
                    "confidence": max_confidence,
                    "evidence": evidence,
                    "pentest_attempted": pentest_attempted,
                    "pentest_failed_reasons": pentest_failed_reasons,
                }

        elif tool_name == "nmap_scan":
            vuln_indicators = [
                (r"state:\s*vulnerable", "NSE script reports vulnerable", 85),
                (r"vulnerable\s+to", "Vulnerability confirmed by scan", 80),
                (r"cve-\d{4}-\d+.*vulnerable", "CVE confirmed vulnerable", 85),
                (r"exploit\s+available", "Exploit code available", 70),
            ]

            max_confidence = 0
            for pattern, desc, confidence in vuln_indicators:
                if re.search(pattern, output_lower):
                    evidence.append(f"Detection: {desc}")
                    max_confidence = max(max_confidence, confidence)

            if evidence:
                evidence.append(
                    "Pentest attempt: Nmap scan only - no exploitation attempt made"
                )
                return {
                    "matched": True,
                    "verdict": "CONFIRMED",
                    "confidence": max_confidence,
                    "evidence": evidence
                    + ["Vulnerability detected by scan - not exploited"],
                    "pentest_attempted": False,
                    "pentest_failed_reasons": [],
                }

        # For nmap scans, treat all evidence as detection, not active exploitation
        if tool_name == "nmap_scan":
            exploitation_indicators = [
                (r"root\s+shell", "Root access detected in service output", 90),
                (r"uid=0\(root\)", "Service running as root detected", 92),
                (r"shell>\s*$", "Shell prompt detected in service output", 88),
                (
                    r"successfully\s+executed\s+command",
                    "Command execution capability detected",
                    85,
                ),
                (r"payload\s+executed", "Payload execution evidence detected", 85),
            ]

            confirmation_patterns = [
                (r"vulnerability\s+confirmed", "Vulnerability confirmed", 75),
                (r"vulnerable\s+version\s+detected", "Vulnerable version detected", 70),
                (r"successfully\s+identified", "Successfully identified", 65),
            ]

            max_confidence = 0
            for pattern, desc, confidence in (
                exploitation_indicators + confirmation_patterns
            ):
                if re.search(pattern, output_lower):
                    evidence.append(f"Detection: {desc}")
                    max_confidence = max(max_confidence, confidence)

            if evidence:
                evidence.append(
                    "Nmap scan detected existing vulnerability - no active exploitation performed"
                )
                return {
                    "matched": True,
                    "verdict": "CONFIRMED",
                    "confidence": max_confidence,
                    "evidence": evidence,
                    "pentest_attempted": False,
                    "pentest_failed_reasons": [],
                }

        # For other tools or fallback, check for actual exploitation
        # Also handle cases where tool_name might be different but exploitation is attempted
        if tool_name != "nmap_scan":
            # Check if any exploit-like activity was attempted for non-nmap tools
            general_exploit_attempt_patterns = [
                (r"exploit", "Exploit activity detected"),
                (r"payload", "Payload activity detected"),
                (r"shellcode", "Shellcode activity detected"),
                (r"reverse.*shell", "Reverse shell attempt detected"),
                (r"bind.*shell", "Bind shell attempt detected"),
                (r"meterpreter", "Meterpreter activity detected"),
                (r"rce", "Remote code execution attempt detected"),
                (r"remote.*code", "Remote code attempt detected"),
                (r"code.*execution", "Code execution attempt detected"),
                (r"command.*execution", "Command execution attempt detected"),
                (r"system.*compromise", "System compromise attempt detected"),
                (r"privilege.*escalation", "Privilege escalation attempt detected"),
                (r"root.*access", "Root access attempt detected"),
                (r"admin.*access", "Admin access attempt detected"),
                (r"backdoor", "Backdoor activity detected"),
                (r"post.*exploitation", "Post-exploitation activity detected"),
            ]

            for pattern, desc in general_exploit_attempt_patterns:
                if re.search(pattern, output_lower):
                    pentest_attempted = True
                    evidence.append(f"General exploit attempt: {desc}")
                    self.logger.debug(
                        f"General exploit attempt detected: {desc} (tool: {tool_name}, pattern: {pattern})"
                    )
                    break

        exploitation_proof = [
            (r"root\s+shell", "Root shell obtained through exploitation", 98),
            (r"uid=0\(root\)", "Root access confirmed through exploitation", 99),
            (r"shell>\s*$", "Shell prompt obtained through exploitation", 95),
            (
                r"successfully\s+executed\s+command",
                "Command execution confirmed through exploitation",
                92,
            ),
            (r"payload\s+executed", "Payload executed successfully", 90),
            # Additional exploitation proof patterns
            (r"\[\+\].*shell", "Shell successfully obtained", 95),
            (r"\[\+\].*meterpreter", "Meterpreter successfully obtained", 98),
            (r"\[\+\].*session", "Session successfully established", 95),
            (r"\[\+\].*root", "Root access successfully obtained", 98),
            (r"\[\+\].*system", "System access successfully obtained", 95),
            (r"\[\+\].*admin", "Admin access successfully obtained", 90),
            (r"\[\+\].*privilege", "Privilege successfully escalated", 85),
            (r"\[\+\].*exploit", "Exploit successfully completed", 90),
            (r"\[\+\].*payload", "Payload successfully executed", 90),
            (r"\[\+\].*command", "Command successfully executed", 85),
            (r"\[\+\].*execute", "Execution successful", 85),
            (r"\[\+\].*access", "Access successfully obtained", 80),
            (r"\[\+\].*login", "Login successful", 80),
            (r"\[\+\].*auth", "Authentication successful", 80),
            (r"\[\+\].*connect", "Connection successful", 75),
            (r"\[\+\].*bind", "Bind successful", 75),
            (r"session.*opened", "Session opened", 95),
            (r"meterpreter.*opened", "Meterpreter opened", 98),
            (r"shell.*opened", "Shell opened", 95),
            (r"command.*shell.*opened", "Command shell opened", 95),
            (r"root.*shell.*opened", "Root shell opened", 98),
            (r"system.*shell.*opened", "System shell opened", 95),
            (r"admin.*shell.*opened", "Admin shell opened", 90),
            (
                r"privilege.*escalation.*successful",
                "Privilege escalation successful",
                85,
            ),
            (r"root.*access.*obtained", "Root access obtained", 98),
            (r"system.*access.*obtained", "System access obtained", 95),
            (r"admin.*access.*obtained", "Admin access obtained", 90),
            (r"privilege.*access.*obtained", "Privilege access obtained", 85),
            (r"exploit.*successful", "Exploit successful", 90),
            (r"payload.*successful", "Payload successful", 90),
            (r"command.*successful", "Command successful", 85),
            (r"execution.*successful", "Execution successful", 85),
            (r"access.*successful", "Access successful", 80),
            (r"login.*successful", "Login successful", 80),
            (r"authentication.*successful", "Authentication successful", 80),
            (r"connection.*successful", "Connection successful", 75),
            (r"bind.*successful", "Bind successful", 75),
        ]

        confirmation_patterns = [
            (r"vulnerability\s+confirmed", "Vulnerability confirmed", 75),
            (r"vulnerable\s+version\s+detected", "Vulnerable version detected", 70),
            (r"successfully\s+identified", "Successfully identified", 65),
        ]

        max_confidence = 0
        final_verdict = None

        for pattern, desc, confidence in exploitation_proof:
            if re.search(pattern, output_lower):
                evidence.append(f"Exploitation proof: {desc}")
                max_confidence = max(max_confidence, confidence)
                final_verdict = "EXPLOITED"

        if not final_verdict:
            for pattern, desc, confidence in confirmation_patterns:
                if re.search(pattern, output_lower):
                    evidence.append(f"Detection: {desc}")
                    max_confidence = max(max_confidence, confidence)
                    final_verdict = "CONFIRMED"

        if evidence and final_verdict:
            evidence.append(
                "Active exploitation performed"
                if final_verdict == "EXPLOITED"
                else "Vulnerability confirmed through detection only"
            )
            return {
                "matched": True,
                "verdict": final_verdict,
                "confidence": max_confidence,
                "evidence": evidence,
                "pentest_attempted": (
                    pentest_attempted if "pentest_attempted" in locals() else False
                ),
                "pentest_failed_reasons": (
                    pentest_failed_reasons
                    if "pentest_failed_reasons" in locals()
                    else []
                ),
            }

        return {
            "matched": False,
            "pentest_attempted": False,
            "pentest_failed_reasons": [],
        }

    def _sanitize_evidence(
        self,
        evidence: List[str],
        tool_result: ToolResult,
        verdict: str,
        session_count: int = 0,
    ) -> List[str]:
        """
        Remove contradictory evidence that doesn't match the actual tool results.

        This prevents LLM hallucinations from claiming success when the exploit failed.
        For example, removes "Meterpreter session established" if no session was created.
        """
        if not evidence:
            return evidence

        sanitized = []

        # Patterns that indicate successful exploitation - only valid if session_count > 0
        success_patterns = [
            "meterpreter session",
            "session established",
            "shell obtained",
            "root access obtained",
            "system access obtained",
            "command execution confirmed",
            "whoami returning",
            "arbitrary command execution",
            "nt authority\\system",
            "uid=0(root)",
        ]

        # Get actual session count from metadata if available
        if tool_result.metadata:
            # Use new field name, fallback to old for backward compatibility
            session_count = tool_result.metadata.get(
                "new_sessions_created",
                tool_result.metadata.get("sessions_established", session_count)
            )

        # Check if tool actually failed
        tool_failed = not tool_result.success

        for ev in evidence:
            ev_lower = ev.lower()

            # Check if this evidence claims exploitation success
            is_success_claim = any(pattern in ev_lower for pattern in success_patterns)

            # Remove success claims if no sessions were established or tool failed
            if is_success_claim:
                if session_count == 0 or tool_failed:
                    self.logger.warning(
                        f"Removing contradictory evidence: '{ev}' "
                        f"(session_count={session_count}, tool_failed={tool_failed})"
                    )
                    continue

            # Keep evidence that matches the actual state
            sanitized.append(ev)

        # If verdict indicates failure but evidence was sanitized, add clarification
        if verdict not in ["COMPROMISED", "EXPLOITED"] and len(sanitized) < len(
            evidence
        ):
            sanitized.append(
                f"Note: Some LLM-generated evidence was removed as it contradicted "
                f"actual results (no sessions established)"
            )

        return sanitized

    def _execute_with_retry(
        self, tool_name: str, params: dict, cve: CVECandidate, force: bool
    ) -> ToolResult:
        """
        Execute tool with intelligent retry logic using adaptive rate limiting.

        Uses the ToolExecutor's execute_with_retry which integrates with
        the AdaptiveRateLimiter for smart rate limit detection and backoff.
        """
        # Check if tool executor has the new retry method
        if hasattr(self.tool_executor, "execute_with_retry"):
            # Use the new adaptive retry mechanism
            result = self.tool_executor.execute_with_retry(
                tool_name=tool_name,
                params=params,
                cve=cve,
                force=force,
                max_retries=self.max_retries,
            )

            # Handle rate limit specific errors with additional context
            if not result.success and result.metadata:
                if result.metadata.get("can_retry"):
                    wait_time = result.metadata.get("wait_time", 0)
                    if wait_time > 0:
                        self.logger.info(
                            f"Rate limit detected for {cve.target}. "
                            f"Wait time: {wait_time:.1f}s. Automatic retry will handle this."
                        )

            return result

        # Fallback to legacy retry logic if new method not available
        last_error = None
        retry_count = 0

        for attempt in range(self.max_retries + 1):
            try:
                if attempt > 0:
                    # Exponential backoff: 2, 4, 8 seconds
                    wait_time = 2**attempt
                    self.logger.info(
                        f"Retry attempt {attempt}/{self.max_retries} "
                        f"after {wait_time}s wait"
                    )
                    time.sleep(wait_time)
                    retry_count = attempt

                result = self.tool_executor.execute_tool(
                    tool_name=tool_name, params=params, cve=cve, force=force
                )

                # Add retry count to metadata
                if result.metadata is None:
                    result.metadata = {}
                result.metadata["retries"] = retry_count

                # Check for rate limit in error - wait and retry
                if not result.success and result.error:
                    if "rate limit" in result.error.lower():
                        wait_time = result.metadata.get("wait_time", 5)
                        self.logger.warning(
                            f"Rate limit detected, waiting {wait_time}s before retry"
                        )
                        time.sleep(wait_time)
                        continue

                # Success or definitive failure (not transient)
                if result.success or not self._is_transient_error(result.error):
                    return result

                last_error = result.error
                self.logger.warning(
                    f"Transient error on attempt {attempt + 1}: {result.error}"
                )

            except Exception as e:
                last_error = str(e)
                self.logger.warning(f"Exception on attempt {attempt + 1}: {e}")
                if not self._is_transient_error(str(e)):
                    break

        # All retries exhausted
        self.logger.error(
            f"Tool execution failed after {self.max_retries + 1} attempts"
        )
        return ToolResult(
            success=False,
            output="",
            error=f"Failed after {self.max_retries + 1} attempts: {last_error}",
            metadata={
                "execution_time": 0,
                "tool_name": tool_name,
                "retries": retry_count,
            },
        )

    def _is_transient_error(self, error_msg: Optional[str]) -> bool:
        """
        Determine if an error is transient and worth retrying.

        Includes rate limit errors which are now handled by adaptive backoff.
        """
        if not error_msg:
            return False

        error_lower = error_msg.lower()
        transient_indicators = [
            "timeout",
            "connection reset",
            "connection refused",
            "temporarily unavailable",
            "resource temporarily unavailable",
            "too many open files",
            "service unavailable",
            # Rate limit indicators - now transient with adaptive backoff
            "rate limit",
            "rate-limit",
            "too many requests",
            "throttle",
            "throttled",
            "slow down",
            "try again later",
            "429",
            "503",
        ]

        return any(indicator in error_lower for indicator in transient_indicators)

    def _try_exploitation_escalation(
        self,
        cve: CVECandidate,
        confirmation_evidence: List[str],
        model_name: Optional[str],
        force: bool,
    ) -> Optional[dict]:
        """
        Attempt exploitation after vulnerability is CONFIRMED by detection.
        This is the key escalation step - moving from detection to exploitation.
        
        ENHANCED: Now tries multiple modules and payloads until one succeeds.

        Args:
            cve: The CVE candidate to exploit
            confirmation_evidence: Evidence from the confirmation scan
            model_name: LLM model to use for planning
            force: Bypass safety checks

        Returns:
            Exploitation result dict or None if exploitation failed/unavailable
        """
        self.logger.info(
            f"Escalating from CONFIRMED to exploitation attempt for {cve.cve_id}"
        )
        self._report_progress("escalating", cve.cve_id, "Attempting exploitation")

        try:
            # Search for available Metasploit modules for this CVE
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if not msf_tool:
                self.logger.warning("Metasploit tool not available for escalation")
                return None

            # Check if Metasploit service is available
            availability = msf_tool.check_availability()
            if not availability.success:
                self.logger.warning(
                    f"Metasploit service unavailable: {availability.error}"
                )
                return None

            # Search for modules matching this CVE
            modules = []
            if hasattr(msf_tool, "search_modules"):
                modules = msf_tool.search_modules(cve.cve_id)
                self.logger.info(
                    f"Found {len(modules)} Metasploit modules for {cve.cve_id}"
                )
            
            # ENHANCED: Also check for known module mappings
            known_module = self._get_known_module_for_cve(cve)
            if known_module:
                # Add known module to the front of the list if not already present
                known_name = known_module.get("name", "")
                if not any(m.get("name") == known_name for m in modules):
                    modules.insert(0, known_module)
                    self.logger.info(f"Added known module mapping: {known_name}")
            
            if not modules:
                self.logger.warning(f"No Metasploit modules found for {cve.cve_id}")
                return None

            # ENHANCED: Try each module until one succeeds (multi-module loop)
            all_failure_reasons = []
            for module_idx, module in enumerate(modules[:5]):  # Try up to 5 modules
                module_name = module.get("name", module.get("fullname", ""))
                if not module_name:
                    continue
                
                self.logger.info(
                    f"Trying module {module_idx + 1}/{min(len(modules), 5)}: {module_name}"
                )
                self._report_progress(
                    "exploiting", cve.cve_id, f"Module {module_idx + 1}: {module_name}"
                )

                # Generate exploitation plan for this specific module
                exploit_plan = self._generate_exploitation_plan(
                    cve, [module], confirmation_evidence, model_name
                )

                if not exploit_plan or not isinstance(exploit_plan, dict):
                    self.logger.warning(f"Failed to generate plan for {module_name}")
                    all_failure_reasons.append(f"{module_name}: Failed to generate plan")
                    continue

                # Ensure the plan uses the correct module
                if "params" not in exploit_plan:
                    exploit_plan["params"] = {}
                exploit_plan["tool"] = "metasploit_exploit"
                exploit_plan["params"]["module"] = module_name

                # ENHANCED: Try multiple payloads for each module
                payloads_to_try = self._get_payloads_for_module(msf_tool, module_name, cve)
                
                for payload_idx, payload in enumerate(payloads_to_try[:3]):  # Try up to 3 payloads
                    self.logger.info(
                        f"  Trying payload {payload_idx + 1}/{min(len(payloads_to_try), 3)}: {payload}"
                    )
                    exploit_plan["params"]["payload"] = payload

                    # LOOP DETECTION: Check if this strategy has been tried before
                    strategy_desc = f"exploit:{module_name}:{payload}"
                    previous_output = ""
                    if all_failure_reasons:
                        previous_output = "; ".join(all_failure_reasons[-3:])

                    loop_result = self._check_for_loop(
                        command=f"{module_name} with {payload}",
                        output=previous_output,
                        strategy=strategy_desc,
                        cve_id=cve.cve_id,
                    )

                    if loop_result and loop_result.is_loop:
                        if loop_result.escalation_requested:
                            # Max retries exceeded - escalate to human
                            self.logger.error(
                                f"Loop detection: escalation requested for {cve.cve_id}"
                            )
                            return self._create_escalation_result(
                                cve=cve,
                                reason="Repeated exploitation attempts detected without progress",
                                failed_attempts=loop_result.retry_count,
                            )
                        elif loop_result.force_new_strategy:
                            # Skip this payload, try generating alternative
                            self.logger.warning(
                                f"Loop detected, skipping {module_name}/{payload}"
                            )
                            all_failure_reasons.append(
                                f"{module_name}/{payload}: Skipped (loop detected)"
                            )
                            continue

                    # Execute exploitation
                    exploit_result = self._execute_with_retry(
                        "metasploit_exploit", exploit_plan.get("params", {}), cve, force
                    )

                    # Log exploitation attempt to RAG
                    if self.rag_manager and exploit_result.output:
                        self.rag_manager.add_tool_output(
                            tool_name="metasploit_exploit",
                            output=exploit_result.output,
                            metadata={
                                "cve_id": cve.cve_id,
                                "escalation": True,
                                "from_confirmation": True,
                                "module": module_name,
                                "payload": payload,
                                "attempt": f"{module_idx + 1}.{payload_idx + 1}",
                            },
                        )

                    # Evaluate exploitation result
                    evaluation = self._evaluate_result_enhanced(
                        cve,
                        "metasploit_exploit",
                        exploit_result,
                        exploit_plan.get("expected_result", "Shell or session established"),
                        model_name,
                    )

                    # Check if exploitation was successful
                    if evaluation.get("verdict") in ["COMPROMISED", "EXPLOITED"]:
                        evaluation["evidence"].append(
                            f"Escalated from CONFIRMED to EXPLOITED via {module_name} with {payload}"
                        )
                        evaluation["pentest_attempted"] = True

                        # Store successful module in RAG for future use
                        if self.rag_manager:
                            self.rag_manager.add_verification_result(
                                cve_id=cve.cve_id,
                                target=cve.get_target_string(),
                                result=str(evaluation),
                                success=True,
                                metadata={
                                    "verdict": evaluation["verdict"],
                                    "module_used": module_name,
                                    "payload_used": payload,
                                    "escalation_success": True,
                                },
                            )

                        self.logger.info(
                            f"SUCCESS: Exploited {cve.cve_id} with {module_name}/{payload}"
                        )

                        # Reset loop detection on success
                        self._reset_loop_detection(
                            cve.cve_id, f"exploit:{module_name}:{payload}"
                        )

                        return evaluation
                    else:
                        # Capture failure reason for this attempt
                        failure_info = f"{module_name}/{payload}: {evaluation.get('verdict', 'FAILED')}"
                        if exploit_result.metadata:
                            failure_analysis = exploit_result.metadata.get("failure_analysis", "")
                            if failure_analysis:
                                failure_info += f" - {failure_analysis[:100]}"
                        all_failure_reasons.append(failure_info)
                        self.logger.info(f"  Attempt failed: {failure_info}")

            # All modules/payloads failed - return aggregated failure info
            self.logger.warning(
                f"All exploitation attempts failed for {cve.cve_id} after trying {len(all_failure_reasons)} combinations"
            )
            
            # Return a comprehensive failure evaluation
            evaluation = {
                "verdict": "CONFIRMED",
                "confidence": 75,
                "evidence": [
                    f"Vulnerability confirmed but exploitation failed after {len(all_failure_reasons)} attempts"
                ],
                "pentest_attempted": True,
                "pentest_failed_reasons": all_failure_reasons,
            }
            return evaluation

        except Exception as e:
            self.logger.warning(f"Exploitation escalation failed: {e}")
            # Return error details instead of None so we capture what went wrong
            return {
                "verdict": "CONFIRMED",
                "confidence": 70,
                "evidence": [f"Exploitation escalation failed with error: {str(e)}"],
                "pentest_attempted": True,
                "pentest_failed_reasons": [f"Escalation exception: {str(e)}"],
            }

    def _attempt_privilege_escalation(
        self,
        cve: CVECandidate,
        session_ids: List[int],
        current_evaluation: dict,
    ) -> dict:
        """
        Attempt privilege escalation on established sessions.

        After successful exploitation, try to escalate privileges to demonstrate
        full system compromise. Uses post-exploitation modules like getsystem,
        local privilege escalation exploits, and credential harvesting.

        Args:
            cve: The CVE candidate that was exploited
            session_ids: List of Metasploit session IDs to escalate
            current_evaluation: Current evaluation dict with EXPLOITED verdict

        Returns:
            Updated evaluation dict, potentially upgraded to COMPROMISED
        """
        if not session_ids:
            return current_evaluation

        self.logger.info(
            f"Attempting privilege escalation on {len(session_ids)} session(s) for {cve.cve_id}"
        )

        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if not msf_tool:
                self.logger.warning("Metasploit tool not available for privilege escalation")
                return current_evaluation

            privesc_evidence = []
            escalation_successful = False

            for session_id in session_ids[:2]:  # Try first 2 sessions max
                self.logger.info(f"Attempting privilege escalation on session {session_id}")

                # Try different privilege escalation techniques
                privesc_techniques = [
                    # Meterpreter getsystem (if meterpreter session)
                    {
                        "command": f"sessions -i {session_id} -c getsystem",
                        "description": "getsystem privilege escalation",
                    },
                    # Check current privileges
                    {
                        "command": f"sessions -i {session_id} -c getuid",
                        "description": "Check current user context",
                    },
                    # Try local exploit suggester (post module)
                    {
                        "module": "post/multi/recon/local_exploit_suggester",
                        "options": {"SESSION": session_id},
                        "description": "Local exploit suggester",
                    },
                ]

                for technique in privesc_techniques:
                    try:
                        if "command" in technique:
                            # Direct session command
                            result = msf_tool.execute_command(technique["command"])
                        elif "module" in technique:
                            # Post-exploitation module
                            result = msf_tool.run_module(
                                module_name=technique["module"],
                                options=technique.get("options", {}),
                            )
                        else:
                            continue

                        if result and result.success:
                            output = result.output or ""
                            output_lower = output.lower()

                            # Check for privilege escalation success indicators
                            if any(ind in output_lower for ind in [
                                "got system",
                                "nt authority\\system",
                                "root",
                                "uid=0",
                                "administrator",
                                "privilege escalation successful",
                            ]):
                                escalation_successful = True
                                privesc_evidence.append(
                                    f"Privilege escalation successful via {technique['description']}"
                                )
                                # Extract relevant output lines
                                for line in output.split("\n"):
                                    if any(kw in line.lower() for kw in [
                                        "system", "root", "uid=0", "admin", "privilege"
                                    ]):
                                        privesc_evidence.append(f"  {line.strip()}")
                                break
                            else:
                                privesc_evidence.append(
                                    f"Attempted {technique['description']}: {output[:100]}"
                                )

                    except Exception as e:
                        self.logger.debug(
                            f"Privilege escalation technique failed: {technique['description']}: {e}"
                        )

                if escalation_successful:
                    break

            # Update evaluation based on privilege escalation results
            if escalation_successful:
                current_evaluation["verdict"] = "COMPROMISED"
                current_evaluation["confidence"] = 100
                current_evaluation["evidence"].extend([
                    "PRIVILEGE ESCALATION SUCCESSFUL - Full system compromise achieved"
                ] + privesc_evidence[:5])
                current_evaluation["privilege_escalation"] = True
                self.logger.info(
                    f"Privilege escalation successful for {cve.cve_id} - verdict upgraded to COMPROMISED"
                )
            else:
                # Escalation attempted but not successful - still EXPLOITED
                current_evaluation["evidence"].append(
                    "Privilege escalation attempted but not successful"
                )
                current_evaluation["privilege_escalation_attempted"] = True
                if privesc_evidence:
                    current_evaluation["evidence"].extend(privesc_evidence[:3])

            return current_evaluation

        except Exception as e:
            self.logger.warning(f"Privilege escalation failed with error: {e}")
            current_evaluation["evidence"].append(
                f"Privilege escalation attempt failed: {str(e)}"
            )
            return current_evaluation

    def _generate_exploitation_plan(
        self,
        cve: CVECandidate,
        available_modules: List[Dict],
        confirmation_evidence: List[str],
        model_name: Optional[str],
    ) -> Optional[dict]:
        """
        Generate an exploitation plan for a confirmed vulnerability.
        Uses available Metasploit modules, confirmation evidence, and
        dynamic payload selection for reliable exploitation.
        """
        try:
            # Check for known CVE-to-module mappings first (dynamic fallback)
            known_module = self._get_known_module_for_cve(cve)
            if known_module and not available_modules:
                available_modules = [known_module]
                self.logger.info(
                    f"Using known module mapping for {cve.cve_id}: {known_module.get('name')}"
                )

            # Get dynamic payload information for the LLM
            payload_context = self._get_payload_context_for_llm(available_modules)

            # Use the prompt template for exploitation planning
            prompt = PromptTemplates.plan_exploitation_after_confirmation(
                cve, available_modules, confirmation_evidence
            )

            # Append dynamic payload information to prompt
            if payload_context:
                prompt += payload_context

            response_str = self.llm_manager.call_with_rag(
                prompt=prompt,
                cve_id=cve.cve_id,
                model=model_name,
                rag_manager=self.rag_manager,
                json_mode=True,
            )

            parsed_json = self.llm_manager.parse_json_response(response_str)

            if not isinstance(parsed_json, dict):
                self.logger.warning(
                    f"Exploitation plan: LLM returned non-dict: {type(parsed_json)}"
                )
                # Try to use known module as fallback
                if known_module:
                    return self._create_default_exploit_plan(cve, known_module)
                return None

            # Validate and fix the plan if needed
            parsed_json = self._validate_and_fix_exploit_plan(
                parsed_json, cve, available_modules, known_module
            )

            return parsed_json

        except Exception as e:
            self.logger.warning(f"Exploitation plan generation failed: {e}")
            # Try known module as last resort
            known_module = self._get_known_module_for_cve(cve)
            if known_module:
                return self._create_default_exploit_plan(cve, known_module)
            return None

    def _get_payload_context_for_llm(self, available_modules: List[Dict]) -> str:
        """
        Get dynamic payload information for LLM consumption.

        Queries Metasploit for compatible payloads for each module and
        formats the information for the LLM prompt.
        """
        payload_context = ""

        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if not msf_tool or not hasattr(msf_tool, "get_payload_info_for_llm"):
                return ""

            for mod in available_modules[:3]:  # Limit to top 3 modules
                mod_name = mod.get("name", mod.get("fullname", ""))
                if not mod_name:
                    continue

                try:
                    payload_info = msf_tool.get_payload_info_for_llm(mod_name)
                    if payload_info:
                        payload_context += f"\n\nCOMPATIBLE PAYLOADS FOR {mod_name}:\n"
                        payload_context += f"Recommended: {payload_info.get('recommended_payload', 'cmd/unix/bind_perl')}\n"
                        compatible = payload_info.get("compatible_payloads", [])
                        if compatible:
                            payload_context += (
                                f"Compatible payloads: {', '.join(compatible[:5])}\n"
                            )
                        payload_context += f"Selection reason: {payload_info.get('selection_reason', 'Dynamic selection')}\n"
                        payload_context += (
                            f"Usage: {payload_info.get('usage_hint', '')}\n"
                        )
                except Exception as e:
                    self.logger.debug(f"Failed to get payload info for {mod_name}: {e}")
                    continue

        except Exception as e:
            self.logger.debug(f"Failed to get payload context: {e}")

        return payload_context

    def _get_known_module_for_cve(self, cve: CVECandidate) -> Optional[Dict]:
        """
        Get known Metasploit module mapping for common CVEs.
        This provides dynamic fallback when module search fails.

        Note: Payloads are no longer hardcoded here. The PayloadManager
        dynamically selects appropriate payloads based on module compatibility.
        """
        # Common CVE to Metasploit module mappings
        # Payloads are dynamically selected by PayloadManager
        cve_module_map = {
            # IRC vulnerabilities
            "CVE-2010-2075": {
                "name": "exploit/unix/irc/unreal_ircd_3281_backdoor",
                "description": "UnrealIRCd 3.2.8.1 Backdoor Command Execution",
            },
            # FTP vulnerabilities
            "CVE-2011-2523": {
                "name": "exploit/unix/ftp/vsftpd_234_backdoor",
                "description": "VSFTPD v2.3.4 Backdoor Command Execution",
            },
            # Samba vulnerabilities
            "CVE-2007-2447": {
                "name": "exploit/multi/samba/usermap_script",
                "description": "Samba usermap_script() Command Execution",
            },
            # SSH/OpenSSL vulnerabilities
            "CVE-2008-0166": {
                "name": "exploit/multi/ssh/sshexec",
                "description": "SSH User Code Execution (for weak key exploitation)",
                "note": "Requires weak key from Debian OpenSSL vulnerability",
            },
            # Web vulnerabilities
            "CVE-2014-6271": {
                "name": "exploit/multi/http/apache_mod_cgi_bash_env",
                "description": "Apache mod_cgi Bash Environment Variable Injection (Shellshock)",
            },
            "CVE-2017-5638": {
                "name": "exploit/multi/http/struts2_content_type_ognl",
                "description": "Apache Struts Jakarta Multipart Parser OGNL Injection",
            },
            # SMB vulnerabilities
            "CVE-2017-0144": {
                "name": "exploit/windows/smb/ms17_010_eternalblue",
                "description": "MS17-010 EternalBlue SMB Remote Windows Kernel Pool Corruption",
            },
            "CVE-2008-4250": {
                "name": "exploit/windows/smb/ms08_067_netapi",
                "description": "MS08-067 Microsoft Server Service Relative Path Stack Corruption",
            },
            # Java/Log4j vulnerabilities
            "CVE-2021-44228": {
                "name": "exploit/multi/http/log4j_jndi_injection",
                "description": "Log4j JNDI Injection RCE",
            },
            # Distcc
            "CVE-2004-2687": {
                "name": "exploit/unix/misc/distcc_exec",
                "description": "DistCC Daemon Command Execution",
            },
            # PostgreSQL
            "CVE-2019-9193": {
                "name": "exploit/multi/postgres/postgres_copy_from_program_cmd_exec",
                "description": "PostgreSQL COPY FROM PROGRAM Command Execution",
            },
            # Tomcat
            "CVE-2017-12617": {
                "name": "exploit/multi/http/tomcat_jsp_upload_bypass",
                "description": "Tomcat JSP Upload Bypass RCE",
            },
            # R services
            "CVE-1999-0651": {
                "name": "exploit/unix/misc/distcc_exec",
                "description": "Remote Shell Services Exploitation",
                "note": "rsh/rlogin services - may require credential guessing",
            },
        }

        cve_id = cve.cve_id.upper()
        return cve_module_map.get(cve_id)

    def _get_payloads_for_module(
        self, msf_tool: Any, module_name: str, cve: CVECandidate
    ) -> List[str]:
        """
        Get a list of payloads to try for a given module.
        Prioritizes bind shells (more reliable in lab environments) then reverse shells.
        
        Args:
            msf_tool: Metasploit tool instance
            module_name: The module path
            cve: CVE candidate for target info
            
        Returns:
            List of payload names to try, ordered by preference
        """
        payloads = []
        
        # Determine platform from module name and port
        is_unix = any(x in module_name.lower() for x in ["unix", "linux", "bsd", "solaris"])
        is_windows = "windows" in module_name.lower()
        port_int = int(cve.port) if cve.port else 0
        
        # Heuristic: common Unix ports suggest Unix target
        unix_ports = [21, 22, 23, 25, 111, 512, 513, 514, 1524, 2049, 3306, 5432, 5900, 6667]
        windows_ports = [135, 139, 445, 3389, 1433, 5985]
        
        if port_int in unix_ports:
            is_unix = True
        elif port_int in windows_ports:
            is_windows = True
        
        # Try to get compatible payloads from the module
        if hasattr(msf_tool, "get_compatible_payloads"):
            try:
                compatible = msf_tool.get_compatible_payloads(module_name)
                if compatible:
                    # Prioritize bind shells over reverse shells
                    bind_payloads = [p for p in compatible if "bind" in p.lower()]
                    reverse_payloads = [p for p in compatible if "reverse" in p.lower()]
                    payloads = bind_payloads[:3] + reverse_payloads[:2]
                    if payloads:
                        self.logger.info(f"Got {len(payloads)} compatible payloads for {module_name}")
                        return payloads
            except Exception as e:
                self.logger.debug(f"Failed to get compatible payloads: {e}")
        
        # Fallback: common payloads based on platform
        if is_unix:
            payloads = [
                "cmd/unix/bind_perl",
                "cmd/unix/bind_netcat",
                "cmd/unix/reverse_perl",
                "cmd/unix/reverse_netcat",
                "generic/shell_bind_tcp",
            ]
        elif is_windows:
            payloads = [
                "windows/shell/bind_tcp",
                "windows/meterpreter/bind_tcp",
                "windows/shell/reverse_tcp",
                "windows/meterpreter/reverse_tcp",
                "generic/shell_bind_tcp",
            ]
        else:
            # Generic payloads for multi-platform modules
            payloads = [
                "cmd/unix/bind_perl",
                "generic/shell_bind_tcp",
                "cmd/unix/reverse_perl",
                "generic/shell_reverse_tcp",
            ]
        
        self.logger.info(f"Using {len(payloads)} fallback payloads for {module_name}")
        return payloads

    def _create_default_exploit_plan(
        self, cve: CVECandidate, module_info: Dict
    ) -> dict:
        """
        Create a default exploitation plan from known module info.
        Payload is dynamically selected by PayloadManager.
        """
        module_name = module_info.get("name", "")

        # Get dynamic payload from PayloadManager
        payload = "cmd/unix/bind_perl"  # Default fallback
        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if msf_tool and hasattr(msf_tool, "payload_manager"):
                result = msf_tool.payload_manager.select_best_payload(module_name)
                if result.selected_payload:
                    payload = result.selected_payload
                    self.logger.info(
                        f"Dynamically selected payload '{payload}' for {module_name}"
                    )
        except Exception as e:
            self.logger.debug(f"Failed to get dynamic payload: {e}")

        return {
            "tool": "metasploit_exploit",
            "params": {
                "module": module_name,
                "target": cve.target,
                "port": cve.port,
                "payload": payload,
                "lport": 4444,
            },
            "rationale": f"Using known module mapping: {module_info.get('description', 'Known exploit')}",
            "expected_result": "Shell or session established",
        }

    def _validate_and_fix_exploit_plan(
        self,
        plan: dict,
        cve: CVECandidate,
        available_modules: List[Dict],
        known_module: Optional[Dict],
    ) -> dict:
        """Validate and fix exploitation plan parameters.

        Dynamically validates that LLM-suggested modules exist in Metasploit
        before accepting them. Falls back to known/available modules if the
        suggested module doesn't exist.
        """
        params = plan.get("params", {})

        # Ensure tool is metasploit_exploit
        plan["tool"] = "metasploit_exploit"

        # Ensure target and port are set
        if "target" not in params or not params["target"]:
            params["target"] = cve.target
        if "port" not in params or not params["port"]:
            params["port"] = cve.port

        # Ensure lport is set for bind payloads
        if "lport" not in params:
            params["lport"] = 4444

        # Validate module path
        module = params.get("module", "")

        # Check if module is obviously invalid (placeholder or empty)
        module_is_invalid = (
            not module or module == "EXACT_MODULE_PATH" or "EXACT_MODULE" in module
        )

        # Dynamically validate module exists in Metasploit
        module_exists = False
        if not module_is_invalid:
            module_exists = self._verify_module_exists(module)
            if not module_exists:
                self.logger.warning(
                    f"LLM suggested module '{module}' does not exist in Metasploit"
                )

        # If module is invalid or doesn't exist, find a valid alternative
        if module_is_invalid or not module_exists:
            valid_module = self._find_valid_module(
                cve, available_modules, known_module, module
            )
            if valid_module:
                params["module"] = valid_module["name"]
                if valid_module.get("payload"):
                    params["payload"] = valid_module["payload"]
                self.logger.info(
                    f"Using validated module '{valid_module['name']}' instead of '{module}'"
                )
            else:
                self.logger.warning(
                    f"No valid module found for {cve.cve_id}, keeping original: {module}"
                )

        # Ensure payload is set
        if "payload" not in params or not params["payload"]:
            # Default to Unix bind shell for Linux targets
            params["payload"] = "cmd/unix/bind_perl"

        plan["params"] = params
        return plan

    def _verify_module_exists(self, module_path: str) -> bool:
        """Dynamically verify that a Metasploit module exists.

        Args:
            module_path: Full path to the module (e.g., 'exploit/unix/ftp/vsftpd_234_backdoor')

        Returns:
            True if the module exists in Metasploit, False otherwise
        """
        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if not msf_tool:
                self.logger.debug("Metasploit tool not available for module validation")
                return False

            # Use the tool's check_module method
            if hasattr(msf_tool, "check_module"):
                exists = msf_tool.check_module(module_path)
                self.logger.debug(f"Module '{module_path}' exists: {exists}")
                return exists

            return False
        except Exception as e:
            self.logger.debug(f"Error checking module '{module_path}': {e}")
            return False

    def _find_valid_module(
        self,
        cve: CVECandidate,
        available_modules: List[Dict],
        known_module: Optional[Dict],
        invalid_module: str = "",
    ) -> Optional[Dict]:
        """Find a valid, existing Metasploit module for the CVE.

        Searches through available modules and known module mappings,
        verifying each exists in Metasploit before returning.

        Args:
            cve: The CVE candidate
            available_modules: Modules from Metasploit search
            known_module: Known module mapping for this CVE
            invalid_module: The invalid module path to avoid

        Returns:
            Dict with 'name' and optional 'payload' keys, or None if no valid module found
        """
        # Priority 1: Check available modules from Metasploit search
        # These should exist since they came from a search, but verify anyway
        for mod in available_modules:
            mod_name = mod.get("name", mod.get("fullname", ""))
            if mod_name and mod_name != invalid_module:
                if self._verify_module_exists(mod_name):
                    return {
                        "name": mod_name,
                        "payload": mod.get("payload", "cmd/unix/bind_perl"),
                    }

        # Priority 2: Check known module mapping
        if known_module:
            mod_name = known_module.get("name", "")
            if mod_name and mod_name != invalid_module:
                if self._verify_module_exists(mod_name):
                    return {
                        "name": mod_name,
                        "payload": known_module.get("payload", "cmd/unix/bind_perl"),
                    }

        # Priority 3: Search for alternative modules if we have a CVE ID
        alternative = self._search_alternative_modules(cve, invalid_module)
        if alternative:
            return alternative

        return None

    def _search_alternative_modules(
        self, cve: CVECandidate, exclude_module: str = ""
    ) -> Optional[Dict]:
        """Search for alternative Metasploit modules for a CVE.

        Performs dynamic searches to find working modules when the
        LLM's suggested module doesn't exist.

        Args:
            cve: The CVE candidate
            exclude_module: Module path to exclude from results

        Returns:
            Dict with 'name' and 'payload' keys, or None if no module found
        """
        try:
            msf_tool = self.tool_executor.get_tool("metasploit_exploit")
            if not msf_tool or not hasattr(msf_tool, "search_modules"):
                return None

            # Build search queries based on CVE info
            search_queries = []

            # Search by CVE ID
            search_queries.append(cve.cve_id)

            # Search by service name
            if cve.service:
                search_queries.append(cve.service)

            # Search by vulnerability keywords from CVE description
            cve_keywords = self._extract_search_keywords(cve)
            search_queries.extend(cve_keywords)

            # Try each search query
            for query in search_queries:
                if not query:
                    continue

                self.logger.debug(f"Searching Metasploit for: {query}")
                modules = msf_tool.search_modules(query)

                for mod in modules:
                    mod_name = mod.get("name", mod.get("fullname", ""))
                    if mod_name and mod_name != exclude_module:
                        # Verify the module actually exists
                        if self._verify_module_exists(mod_name):
                            self.logger.info(
                                f"Found alternative module via search '{query}': {mod_name}"
                            )
                            return {
                                "name": mod_name,
                                "payload": "cmd/unix/bind_perl",
                            }

            return None

        except Exception as e:
            self.logger.debug(f"Alternative module search failed: {e}")
            return None

    def _extract_search_keywords(self, cve: CVECandidate) -> List[str]:
        """Extract useful search keywords from CVE information.

        Args:
            cve: The CVE candidate

        Returns:
            List of search keywords
        """
        keywords = []

        # Common vulnerability/service mappings for better search
        cve_keyword_map = {
            "log4j": ["log4j", "log4shell", "jndi"],
            "struts": ["struts", "ognl", "apache struts"],
            "shellshock": ["bash", "cgi", "shellshock"],
            "eternalblue": ["smb", "eternalblue", "ms17"],
            "vsftpd": ["vsftpd", "ftp backdoor"],
            "samba": ["samba", "usermap"],
            "mysql": ["mysql"],
            "postgresql": ["postgres", "postgresql"],
            "vnc": ["vnc"],
            "ssh": ["ssh"],
            "tomcat": ["tomcat"],
            "jenkins": ["jenkins"],
            "elasticsearch": ["elasticsearch"],
        }

        # Check CVE ID for known patterns
        cve_lower = cve.cve_id.lower()

        # Check service for known patterns
        service_lower = (cve.service or "").lower()
        for key, values in cve_keyword_map.items():
            if key in cve_lower or key in service_lower:
                keywords.extend(values)
                break

        # Add version info if available
        if cve.version:
            keywords.append(cve.version)

        return keywords[:3]  # Limit to avoid too many searches

    def _try_fallback_verification(
        self,
        cve: CVECandidate,
        primary_tool: str,
        model_name: Optional[str],
        force: bool,
    ) -> Optional[dict]:
        """
        Try alternative verification method if primary method was inconclusive.
        IMPORTANT: Now includes escalation from detection to exploitation.
        """
        # Define fallback/escalation strategy
        # Key change: nmap_scan -> metasploit_exploit for exploitation escalation
        fallback_map = {
            "metasploit_exploit": "nmap_scan",  # If exploit fails, try detection
            "nmap_scan": "metasploit_exploit",  # If detection confirms, try exploit
            "patch_check": "nmap_scan",
        }

        fallback_tool = fallback_map.get(primary_tool)
        if not fallback_tool:
            self.logger.info("No fallback tool available")
            return None

        self.logger.info(f"Attempting fallback verification with {fallback_tool}")

        try:
            # Generate fallback plan
            fallback_plan = self._generate_fallback_plan(cve, fallback_tool, model_name)
            if not fallback_plan:
                return None

            # Validate fallback_plan is a dictionary
            if not isinstance(fallback_plan, dict):
                self.logger.warning(
                    f"Fallback plan is not a dict: {type(fallback_plan)}"
                )
                return None

            # Execute fallback tool
            params = fallback_plan.get("params", {})
            if not isinstance(params, dict):
                self.logger.error(
                    f"Fallback params is not a dict: {type(params)} - {str(params)[:100]}"
                )
                return None

            tool_result = self._execute_with_retry(fallback_tool, params, cve, force)

            # Log fallback result to RAG
            if self.rag_manager and tool_result.output:
                self.rag_manager.add_tool_output(
                    tool_name=fallback_tool,
                    output=tool_result.output,
                    metadata={"cve_id": cve.cve_id, "fallback": True},
                )

            # Evaluate fallback result
            evaluation = self._evaluate_result_enhanced(
                cve,
                fallback_tool,
                tool_result,
                fallback_plan["expected_result"],
                model_name,
            )

            # Only accept fallback if it provides better confidence
            if evaluation["confidence"] > 70:
                evaluation["evidence"].append(
                    f"Verified using fallback method: {fallback_tool}"
                )
                return evaluation

        except Exception as e:
            self.logger.warning(f"Fallback verification failed: {e}")

        return None

    def _generate_fallback_plan(
        self, cve: CVECandidate, tool_name: str, model_name: Optional[str]
    ) -> Optional[dict]:
        """
        Generate a fallback verification plan for a specific tool
        """
        try:
            prompt = PromptTemplates.plan_fallback_exploitation(cve, tool_name)
            response_str = self.llm_manager.call_with_rag(
                prompt=prompt,
                cve_id=cve.cve_id,
                model=model_name,
                rag_manager=self.rag_manager,
                json_mode=True,
            )

            parsed_json = self.llm_manager.parse_json_response(response_str)

            # Validate that parsed_json is actually a dictionary
            if not isinstance(parsed_json, dict):
                self.logger.warning(
                    f"Fallback plan: LLM returned non-dict response: {type(parsed_json)}"
                )
                return None

            # Validate plan structure
            required_fields = ["params", "expected_result"]
            if not all(field in parsed_json for field in required_fields):
                return None

            return parsed_json

        except Exception as e:
            self.logger.warning(f"Fallback plan generation failed: {e}")
            return None

    def _extract_fp_pattern(self, cve: CVECandidate, tool_result: ToolResult) -> str:
        """Extract false positive pattern for learning"""
        return f"{cve.service} {cve.version or 'unknown'} - {tool_result.output[:100]}"

    def _check_for_loop(
        self,
        command: str,
        output: str,
        strategy: str,
        cve_id: str,
    ) -> Optional[LoopDetectionResult]:
        """
        Check if current attempt is semantically similar to previous attempts.

        Uses the RepetitionIdentifier from AutoPentester paper to detect loops.
        Returns None if loop detection is disabled.

        Args:
            command: The command/plan being executed
            output: Previous tool output (empty string for first attempt)
            strategy: High-level strategy description
            cve_id: CVE identifier for context

        Returns:
            LoopDetectionResult if loop detection is enabled, None otherwise
        """
        if not self.enable_loop_detection or self.repetition_identifier is None:
            return None

        try:
            result = self.repetition_identifier.check_for_loop(
                command=command,
                output=output,
                strategy=strategy,
                cve_id=cve_id,
            )

            if result.is_loop:
                self.logger.warning(
                    f"Loop detected for {cve_id}: similarity={result.similarity_score:.2f}, "
                    f"retry={result.retry_count}, escalation={result.escalation_requested}"
                )

                # Log to RAG for learning if available
                if self.rag_manager and hasattr(self.rag_manager, "add_failure_case"):
                    try:
                        self.rag_manager.add_failure_case(
                            command=command,
                            error_output=f"Loop detected (similarity: {result.similarity_score:.2f})",
                            corrected_command="",  # No corrected command yet
                            cve_id=cve_id,
                            success_signature=None,
                        )
                    except Exception as rag_error:
                        self.logger.debug(f"Could not log loop to RAG: {rag_error}")

            return result

        except Exception as e:
            self.logger.warning(f"Loop detection failed for {cve_id}: {e}")
            return None

    def _generate_alternative_strategy(
        self,
        cve: CVECandidate,
        failed_strategies: List[str],
        model_name: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Generate an alternative exploitation strategy when loop is detected.

        Called when RepetitionIdentifier detects repetitive approaches.
        Forces the LLM to consider completely different attack vectors.

        Args:
            cve: The CVE candidate
            failed_strategies: List of strategies that have already been tried
            model_name: Optional LLM model name

        Returns:
            New exploitation plan dict or None if no alternatives available
        """
        if not failed_strategies:
            return None

        self.logger.info(
            f"Generating alternative strategy for {cve.cve_id} "
            f"(avoiding {len(failed_strategies)} failed approaches)"
        )

        # Build prompt forcing alternative approach
        failed_list = "\n".join(f"- {s}" for s in failed_strategies[-5:])

        prompt = f"""You are planning exploitation for {cve.cve_id} on {cve.get_target_string()}.

CRITICAL: The following strategies have ALREADY FAILED and MUST NOT be repeated:
{failed_list}

You MUST choose a COMPLETELY DIFFERENT approach. Consider:
1. Different exploit modules (not just different payloads)
2. Different attack vectors (network vs local, authenticated vs unauthenticated)
3. Different tools (nmap for recon if MSF failed, or vice versa)
4. Alternative vulnerabilities in the same service
5. Chained attacks using multiple steps

CVE Details:
- CVE ID: {cve.cve_id}
- Target: {cve.target}:{cve.port}
- Service: {cve.service}
- Version: {cve.version or 'unknown'}

Respond with a JSON object:
{{
    "tool": "metasploit_exploit" or "nmap_scan",
    "params": {{"module": "...", "target": "...", ...}},
    "rationale": "Why this approach is different from failed attempts",
    "expected_result": "What success looks like",
    "alternative_approach": true
}}
"""

        try:
            response_str = self.llm_manager.call_with_rag(
                prompt=prompt,
                cve_id=cve.cve_id,
                model=model_name,
                rag_manager=self.rag_manager,
                json_mode=True,
            )

            parsed = self.llm_manager.parse_json_response(response_str)
            if isinstance(parsed, dict) and "tool" in parsed:
                parsed["alternative_approach"] = True
                self.logger.info(
                    f"Generated alternative strategy: {parsed.get('rationale', 'N/A')[:100]}"
                )
                return parsed

        except Exception as e:
            self.logger.error(f"Failed to generate alternative strategy: {e}")

        return None

    def _create_escalation_result(
        self,
        cve: CVECandidate,
        reason: str,
        failed_attempts: int,
    ) -> Dict[str, Any]:
        """
        Create result indicating human escalation is needed.

        Called when max retries are exceeded and no alternative strategies work.

        Args:
            cve: The CVE candidate
            reason: Reason for escalation
            failed_attempts: Number of failed attempts

        Returns:
            Verification result dict with ESCALATION_NEEDED verdict
        """
        self.logger.error(
            f"Escalation needed for {cve.cve_id}: {reason} "
            f"after {failed_attempts} attempts"
        )

        return {
            "cve_id": cve.cve_id,
            "target": cve.get_target_string(),
            "verdict": "ESCALATION_NEEDED",
            "confidence": 0,
            "evidence": [
                f"Automated exploitation failed after {failed_attempts} attempts",
                f"Reason: {reason}",
                "Human operator intervention required",
            ],
            "tool_used": None,
            "execution_time": 0,
            "timestamp": datetime.now().isoformat(),
            "retries": failed_attempts,
            "pentest_attempted": True,
            "pentest_failed_reasons": [reason],
            "escalation_details": {
                "reason": reason,
                "failed_attempts": failed_attempts,
                "recommendation": "Manual analysis required - automated approaches exhausted",
            },
        }

    def _reset_loop_detection(self, cve_id: str, strategy: str) -> None:
        """
        Reset loop detection counters after successful exploitation.

        Args:
            cve_id: CVE identifier
            strategy: Strategy that succeeded
        """
        if self.repetition_identifier is not None:
            self.repetition_identifier.reset_retry_counter(cve_id, strategy)
            self.logger.debug(f"Reset loop detection for {cve_id}")

    def _report_progress(self, step: str, cve_id: str, details: str):
        """Report progress to callback if available"""
        if self.progress_callback:
            self.progress_callback(step, cve_id, details)
