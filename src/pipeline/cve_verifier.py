import logging
from datetime import datetime
from typing import Optional, Dict, Any, Callable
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
    ):
        self.llm_manager = llm_manager
        self.tool_executor = tool_executor
        self.rag_manager = rag_manager
        self.dry_run = dry_run
        self.progress_callback = progress_callback
        self.logger = logging.getLogger(__name__)

    def verify(
        self, cve: CVECandidate, model_name: Optional[str] = None, force: bool = False
    ) -> dict:
        """
        Verify a single CVE

        Workflow:
        1. LLM generates exploitation plan
        2. Execute tool (if not dry-run)
        3. LLM evaluates result
        4. Store result in RAG
        5. Return verification result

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

            # Step 2: Execute tool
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
                tool_result = self.tool_executor.execute_tool(
                    tool_name=plan["tool"], params=plan["params"], cve=cve, force=force
                )

            # Log tool output to RAG
            if self.rag_manager and tool_result.output:
                self.rag_manager.add_tool_output(
                    tool_name=plan["tool"],
                    output=tool_result.output,
                    metadata={"cve_id": cve.cve_id},
                )

            # Step 3: Evaluate result
            self._report_progress("evaluating", cve.cve_id, "")
            evaluation = self._evaluate_result(
                cve, plan["tool"], tool_result, plan["expected_result"], model_name
            )

            # Step 4: Store result in RAG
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

            # Step 5: Return result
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
        """Evaluate tool execution result via LLM"""
        if not tool_result.success:
            # Tool failed - likely not vulnerable
            return {
                "verdict": "FALSE_POSITIVE",
                "confidence": 70,
                "evidence": [f"Tool execution failed: {tool_result.error}"],
            }

        prompt = PromptTemplates.evaluate_result(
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
            return parsed_json

        except Exception as e:
            self.logger.warning(f"LLM evaluation failed: {e}")
            # Default to CONFIRMED with low confidence if LLM fails
            return {
                "verdict": "CONFIRMED",
                "confidence": 50,
                "evidence": ["LLM evaluation failed, manual review needed"],
            }

    def _extract_fp_pattern(self, cve: CVECandidate, tool_result: ToolResult) -> str:
        """Extract false positive pattern for learning"""
        return f"{cve.service} {cve.version or 'unknown'} - {tool_result.output[:100]}"

    def _report_progress(self, step: str, cve_id: str, details: str):
        """Report progress to callback if available"""
        if self.progress_callback:
            self.progress_callback(step, cve_id, details)
