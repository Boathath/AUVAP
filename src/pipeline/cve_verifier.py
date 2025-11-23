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


class CVEVerifier:
    """Verify a single CVE through LLM planning and tool execution"""

    def __init__(
        self,
        llm_manager: LLMManager,
        tool_executor: ToolExecutor,
        rag_manager: Optional[RAGManager] = None,
        dry_run: bool = False,
        progress_callback: Optional[Callable] = None,
        max_retries: int = 2,
        enable_fallback: bool = True,
    ):
        self.llm_manager = llm_manager
        self.tool_executor = tool_executor
        self.rag_manager = rag_manager
        self.dry_run = dry_run
        self.progress_callback = progress_callback
        self.max_retries = max_retries
        self.enable_fallback = enable_fallback
        self.logger = logging.getLogger(__name__)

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

            # Step 5: Store result in RAG
            self._report_progress("storing", cve.cve_id, "")
            if self.rag_manager:
                self.rag_manager.add_verification_result(
                    cve_id=cve.cve_id,
                    target=cve.get_target_string(),
                    result=str(evaluation),
                    success=(evaluation["verdict"] in ["EXPLOITED", "CONFIRMED"]),
                    metadata={
                        "verdict": evaluation["verdict"],
                        "confidence": evaluation["confidence"],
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

            return {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "verdict": evaluation["verdict"],
                "confidence": evaluation["confidence"],
                "evidence": evaluation["evidence"],
                "tool_used": plan["tool"],
                "execution_time": execution_time,
                "timestamp": datetime.now().isoformat(),
                "retries": tool_result.metadata.get("retries", 0) if tool_result.metadata else 0,
            }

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
            }

    def _generate_plan(self, cve: CVECandidate, model_name: Optional[str]) -> dict:
        """Generate exploitation plan via LLM"""
        prompt = PromptTemplates.plan_exploitation(cve)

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

        # Validate plan structure
        required_fields = ["tool", "params", "rationale", "expected_result"]
        if not all(field in parsed_json for field in required_fields):
            raise ValueError(f"Plan missing required fields: {required_fields}")

        return parsed_json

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
        Enhanced evaluation with pattern matching and nuanced failure handling
        """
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
            elif "permission denied" in error_msg.lower() or "unauthorized" in error_msg.lower():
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
        if pattern_result["matched"]:
            return {
                "verdict": pattern_result["verdict"],
                "confidence": pattern_result["confidence"],
                "evidence": pattern_result["evidence"],
            }

        # Fall back to LLM evaluation
        prompt = PromptTemplates.evaluate_result_enhanced(
            cve, tool_name, tool_result.output, expected_result
        )

        try:
            response_str = self.llm_manager.call_with_rag(
                prompt=prompt,
                cve_id=cve.cve_id,
                model=model_name,
                rag_manager=self.rag_manager,
                json_mode=True,
            )

            parsed_json = self.llm_manager.parse_json_response(response_str)

            # Validate verdict values
            valid_verdicts = ["EXPLOITED", "CONFIRMED", "FALSE_POSITIVE", "INCONCLUSIVE"]
            if parsed_json.get("verdict") not in valid_verdicts:
                self.logger.warning(
                    f"Invalid verdict '{parsed_json.get('verdict')}', "
                    f"defaulting to INCONCLUSIVE"
                )
                parsed_json["verdict"] = "INCONCLUSIVE"
                parsed_json["confidence"] = min(parsed_json.get("confidence", 50), 50)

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

    def _check_exploit_patterns(
        self, output: str, tool_name: str
    ) -> Dict[str, Any]:
        """
        Check for known exploit success patterns in tool output.
        
        CRITICAL: Only return EXPLOITED if there is PROOF of actual exploitation
        such as shell obtained, session opened, or RCE confirmed.
        Return CONFIRMED for vulnerability detection without exploitation.
        """
        if not output:
            return {"matched": False}

        output_lower = output.lower()
        evidence: List[str] = []

        if tool_name == "metasploit_exploit":
            exploitation_indicators = [
                (r"session\s+\d+\s+opened", "Session established", 95, "EXPLOITED"),
                (r"meterpreter\s+session", "Meterpreter session active", 98, "EXPLOITED"),
                (r"command\s+shell\s+session", "Command shell obtained", 95, "EXPLOITED"),
                (r"shell\s+opened", "Shell opened", 95, "EXPLOITED"),
            ]

            confirmation_indicators = [
                (r"target\s+appears\s+vulnerable", "Target appears vulnerable", 75, "CONFIRMED"),
                (r"check\s+successful", "Check indicates vulnerability", 70, "CONFIRMED"),
                (r"vulnerable\s+to", "Vulnerable to exploit", 70, "CONFIRMED"),
                (r"exploit\s+completed\s+successfully", "Exploit completed successfully", 85, "EXPLOITED"),
            ]

            max_confidence = 0
            final_verdict = "CONFIRMED"

            for pattern, desc, confidence, verdict in exploitation_indicators:
                if re.search(pattern, output_lower):
                    evidence.append(f"Exploitation proof: {desc}")
                    max_confidence = max(max_confidence, confidence)
                    final_verdict = "EXPLOITED"

            if final_verdict != "EXPLOITED":
                for pattern, desc, confidence, verdict in confirmation_indicators:
                    if re.search(pattern, output_lower):
                        evidence.append(f"Detection: {desc}")
                        max_confidence = max(max_confidence, confidence)
                        final_verdict = verdict

            if evidence:
                return {
                    "matched": True,
                    "verdict": final_verdict,
                    "confidence": max_confidence,
                    "evidence": evidence + [
                        "Metasploit session obtained - real exploitation confirmed" 
                        if final_verdict == "EXPLOITED" 
                        else "Vulnerability confirmed but not actively exploited"
                    ],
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
                return {
                    "matched": True,
                    "verdict": "CONFIRMED",
                    "confidence": max_confidence,
                    "evidence": evidence + ["Vulnerability detected by scan - not exploited"],
                }

        exploitation_proof = [
            (r"root\s+shell", "Root shell obtained", 98),
            (r"uid=0\(root\)", "Root access confirmed", 99),
            (r"shell>\s*$", "Shell prompt obtained", 95),
            (r"successfully\s+executed\s+command", "Command execution confirmed", 92),
            (r"payload\s+executed", "Payload executed successfully", 90),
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
            return {
                "matched": True,
                "verdict": final_verdict,
                "confidence": max_confidence,
                "evidence": evidence + [
                    "Real exploitation proof found in output" 
                    if final_verdict == "EXPLOITED" 
                    else "Vulnerability confirmed through detection only"
                ],
            }

        return {"matched": False}


    def _execute_with_retry(
        self, tool_name: str, params: dict, cve: CVECandidate, force: bool
    ) -> ToolResult:
        """
        Execute tool with exponential backoff retry logic
        """
        last_error = None
        retry_count = 0

        for attempt in range(self.max_retries + 1):
            try:
                if attempt > 0:
                    # Exponential backoff: 2, 4, 8 seconds
                    wait_time = 2 ** attempt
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
            metadata={"execution_time": 0, "tool_name": tool_name, "retries": retry_count},
        )

    def _is_transient_error(self, error_msg: Optional[str]) -> bool:
        """
        Determine if an error is transient and worth retrying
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
        ]

        return any(indicator in error_lower for indicator in transient_indicators)

    def _try_fallback_verification(
        self,
        cve: CVECandidate,
        primary_tool: str,
        model_name: Optional[str],
        force: bool,
    ) -> Optional[dict]:
        """
        Try alternative verification method if primary method was inconclusive
        """
        # Define fallback strategy
        fallback_map = {
            "metasploit_exploit": "nmap_scan",
            "nmap_scan": "patch_check",
            "patch_check": None,
        }

        fallback_tool = fallback_map.get(primary_tool)
        if not fallback_tool:
            self.logger.info("No fallback tool available")
            return None

        self.logger.info(f"Attempting fallback verification with {fallback_tool}")

        try:
            # Generate fallback plan
            fallback_plan = self._generate_fallback_plan(
                cve, fallback_tool, model_name
            )
            if not fallback_plan:
                return None

            # Execute fallback tool
            tool_result = self._execute_with_retry(
                fallback_tool, fallback_plan["params"], cve, force
            )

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

    def _report_progress(self, step: str, cve_id: str, details: str):
        """Report progress to callback if available"""
        if self.progress_callback:
            self.progress_callback(step, cve_id, details)
