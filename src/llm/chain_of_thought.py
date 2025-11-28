"""
Chain of Thought (CoT) reasoning module for enhanced LLM decision-making.

Implements structured reasoning patterns for:
- Multi-step vulnerability analysis
- Exploitation planning with explicit reasoning
- Evidence evaluation with transparent logic
- Self-verification and error checking

CoT improves accuracy by forcing the model to show its work,
making the reasoning process transparent and auditable.
"""

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from src.utils.logger import logger


class ReasoningStrategy(Enum):
    """Available Chain of Thought reasoning strategies."""

    ZERO_SHOT_COT = "zero_shot_cot"  # "Let's think step by step"
    FEW_SHOT_COT = "few_shot_cot"  # Examples with reasoning
    SELF_CONSISTENCY = "self_consistency"  # Multiple reasoning paths
    TREE_OF_THOUGHT = "tree_of_thought"  # Branching exploration
    REACT = "react"  # Reasoning + Acting interleaved


@dataclass
class ReasoningStep:
    """A single step in the chain of thought reasoning."""

    step_number: int
    thought: str
    action: Optional[str] = None
    observation: Optional[str] = None
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "step": self.step_number,
            "thought": self.thought,
            "action": self.action,
            "observation": self.observation,
            "confidence": self.confidence,
        }


@dataclass
class ReasoningChain:
    """Complete chain of thought reasoning result."""

    strategy: ReasoningStrategy
    steps: List[ReasoningStep] = field(default_factory=list)
    final_answer: Optional[str] = None
    final_confidence: float = 0.0
    raw_reasoning: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_step(self, step: ReasoningStep) -> None:
        """Add a reasoning step to the chain."""
        self.steps.append(step)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "strategy": self.strategy.value,
            "steps": [s.to_dict() for s in self.steps],
            "final_answer": self.final_answer,
            "final_confidence": self.final_confidence,
            "raw_reasoning": self.raw_reasoning,
            "metadata": self.metadata,
        }


class ChainOfThoughtPrompts:
    """Prompt templates for Chain of Thought reasoning."""

    # Zero-shot CoT trigger phrases
    ZERO_SHOT_TRIGGERS = [
        "Let's think step by step.",
        "Let's work through this systematically.",
        "Let's analyze this carefully, step by step.",
        "Let's break this down into steps.",
    ]

    @staticmethod
    def get_cot_system_prompt() -> str:
        """Get the system prompt that enables CoT reasoning."""
        return """You are an expert penetration testing assistant with strong analytical skills.

When solving problems, think through them step by step before giving your answer. Show your reasoning process - this helps catch errors and leads to better decisions.

FORMAT YOUR RESPONSE:
<thinking>
[Your step-by-step reasoning - analyze the problem, consider options, work through the logic]
</thinking>

<answer>
[Your final answer in the requested format]
</answer>

<confidence>
[0-100 score with brief justification for your confidence level]
</confidence>

Be thorough in your thinking but concise in your final answer."""

    @staticmethod
    def wrap_with_cot(prompt: str, strategy: ReasoningStrategy = ReasoningStrategy.ZERO_SHOT_COT) -> str:
        """Wrap a prompt with Chain of Thought instructions."""
        if strategy == ReasoningStrategy.ZERO_SHOT_COT:
            return f"""{prompt}

{ChainOfThoughtPrompts.ZERO_SHOT_TRIGGERS[0]}

Structure your response as:
<thinking>
[Your step-by-step reasoning process]
</thinking>

<answer>
[Your final answer in the requested format]
</answer>

<confidence>
[0-100 confidence score with brief justification]
</confidence>"""

        elif strategy == ReasoningStrategy.REACT:
            return f"""{prompt}

Use the ReAct (Reasoning + Acting) pattern:
<thought>What do I need to figure out?</thought>
<action>What information do I need or what should I do?</action>
<observation>What did I learn or observe?</observation>
... repeat as needed ...
<thought>Final reasoning based on all observations</thought>
<answer>Final answer in requested format</answer>
<confidence>0-100 score</confidence>"""

        elif strategy == ReasoningStrategy.SELF_CONSISTENCY:
            return f"""{prompt}

Generate THREE different reasoning paths to the answer:

PATH 1:
<thinking>[First reasoning approach]</thinking>
<answer>[Answer from path 1]</answer>

PATH 2:
<thinking>[Second reasoning approach]</thinking>
<answer>[Answer from path 2]</answer>

PATH 3:
<thinking>[Third reasoning approach]</thinking>
<answer>[Answer from path 3]</answer>

FINAL CONSENSUS:
<answer>[Most consistent answer across paths]</answer>
<confidence>[0-100 based on path agreement]</confidence>"""

        else:
            # Default to zero-shot
            return ChainOfThoughtPrompts.wrap_with_cot(prompt, ReasoningStrategy.ZERO_SHOT_COT)

    @staticmethod
    def get_exploitation_cot_prompt(
        cve_id: str,
        target: str,
        port: int,
        service: str,
        version: str,
        available_modules: List[str],
    ) -> str:
        """Generate a CoT prompt for exploitation planning."""
        modules_str = "\n".join(f"  - {m}" for m in available_modules[:10])

        return f"""EXPLOITATION PLANNING TASK

TARGET INFORMATION:
- CVE: {cve_id}
- Target IP: {target}
- Port: {port}
- Service: {service}
- Version: {version}

AVAILABLE EXPLOIT MODULES:
{modules_str}

REQUIRED OUTPUT FORMAT:
{{
  "tool": "metasploit_exploit",
  "params": {{
    "module": "exact/module/path",
    "target": "{target}",
    "port": {port},
    "payload": "appropriate/payload",
    "lport": 4444
  }},
  "rationale": "reasoning summary",
  "expected_result": "expected outcome"
}}

Think through this problem step by step. Consider the service type, CVE requirements, module compatibility, and payload selection. Reason about what could go wrong and how confident you are in your choices.

<thinking>
[Your reasoning process here - analyze the problem, consider options, evaluate tradeoffs]
</thinking>

<answer>
[JSON object as specified above]
</answer>

<confidence>
[0-100 with justification]
</confidence>"""

    @staticmethod
    def get_evaluation_cot_prompt(
        cve_id: str,
        tool_name: str,
        tool_output: str,
        expected_result: str,
    ) -> str:
        """Generate a CoT prompt for result evaluation."""
        # Truncate long outputs for prompt
        truncated_output = tool_output[:3000] + "..." if len(tool_output) > 3000 else tool_output

        return f"""EXPLOITATION RESULT EVALUATION

CVE: {cve_id}
TOOL USED: {tool_name}
EXPECTED RESULT: {expected_result}

TOOL OUTPUT:
{truncated_output}

EVALUATION CRITERIA:
- COMPROMISED: Full system access with shell/session obtained (root/SYSTEM)
- EXPLOITED: RCE achieved but possibly limited privileges
- CONFIRMED: Vulnerability exists but not exploited
- FALSE_POSITIVE: Target not vulnerable or patched
- INCONCLUSIVE: Unable to determine status

REQUIRED OUTPUT FORMAT:
{{
  "verdict": "VERDICT",
  "confidence": 0-100,
  "evidence": ["evidence item 1", "evidence item 2"],
  "access_level": "NONE|USER|ROOT|SYSTEM|ADMIN",
  "persistence": "NONE|SHELL|METERPRETER|BACKDOOR"
}}

Analyze the tool output carefully. Look for success indicators like session IDs, shell prompts, [+] messages, or failure indicators like [-] messages, timeouts, and errors. Reason about what actually happened and how certain you are.

<thinking>
[Your analysis of the output - what do you observe? what does it mean? how confident are you?]
</thinking>

<answer>
[JSON object as specified above]
</answer>

<confidence>
[0-100 with evidence-based justification]
</confidence>"""

    @staticmethod
    def get_reconnaissance_cot_prompt(
        cve_id: str,
        target: str,
        port: int,
        scan_output: str,
    ) -> str:
        """Generate a CoT prompt for reconnaissance analysis."""
        truncated_output = scan_output[:3000] + "..." if len(scan_output) > 3000 else scan_output

        return f"""RECONNAISSANCE ANALYSIS

CVE: {cve_id}
TARGET: {target}:{port}

SCAN OUTPUT:
{truncated_output}

ANALYSIS GOALS:
1. Identify the actual service running on the port
2. Determine if the service is vulnerable to the specified CVE
3. Recommend next steps (exploit or abort)

REQUIRED OUTPUT FORMAT:
{{
  "detected_service": "service name",
  "service_version": "detected version",
  "service_match": "YES|NO|PARTIAL|UNKNOWN",
  "proceed_to_exploit": "YES|NO|NEED_MORE_INFO",
  "recommended_action": "EXPLOIT|RECON|ALTERNATIVE|ABORT",
  "recommended_module": "module path or null",
  "mismatch_reason": "explanation if service doesn't match",
  "evidence": ["fingerprint evidence", "version evidence"],
  "confidence": 0-100
}}

Analyze the scan output to identify what service is actually running. Consider whether {cve_id} applies to this service and version. Think about what the evidence tells you and how confident you are in your assessment.

<thinking>
[Your analysis - what service do you see? does the CVE apply? what should be done next?]
</thinking>

<answer>
[JSON object as specified above]
</answer>

<confidence>
[0-100 based on evidence quality]
</confidence>"""


class ChainOfThoughtParser:
    """Parse Chain of Thought responses from LLM output."""

    # Regex patterns for extracting CoT sections
    THINKING_PATTERN = re.compile(r"<thinking>(.*?)</thinking>", re.DOTALL | re.IGNORECASE)
    ANSWER_PATTERN = re.compile(r"<answer>(.*?)</answer>", re.DOTALL | re.IGNORECASE)
    CONFIDENCE_PATTERN = re.compile(r"<confidence>(.*?)</confidence>", re.DOTALL | re.IGNORECASE)
    THOUGHT_PATTERN = re.compile(r"<thought>(.*?)</thought>", re.DOTALL | re.IGNORECASE)
    ACTION_PATTERN = re.compile(r"<action>(.*?)</action>", re.DOTALL | re.IGNORECASE)
    OBSERVATION_PATTERN = re.compile(r"<observation>(.*?)</observation>", re.DOTALL | re.IGNORECASE)
    STEP_PATTERN = re.compile(r"Step\s*(\d+)[:\s-]*(.+?)(?=Step\s*\d+|$)", re.DOTALL | re.IGNORECASE)

    @classmethod
    def parse_response(
        cls,
        response: str,
        strategy: ReasoningStrategy = ReasoningStrategy.ZERO_SHOT_COT,
    ) -> ReasoningChain:
        """Parse an LLM response into a structured ReasoningChain."""
        chain = ReasoningChain(strategy=strategy, raw_reasoning=response)

        # Extract thinking section
        thinking_match = cls.THINKING_PATTERN.search(response)
        if thinking_match:
            thinking_content = thinking_match.group(1).strip()
            chain.metadata["thinking"] = thinking_content

            # Parse individual steps from thinking
            steps = cls.STEP_PATTERN.findall(thinking_content)
            for step_num, step_content in steps:
                chain.add_step(
                    ReasoningStep(
                        step_number=int(step_num),
                        thought=step_content.strip(),
                    )
                )

        # Extract answer section
        answer_match = cls.ANSWER_PATTERN.search(response)
        if answer_match:
            chain.final_answer = answer_match.group(1).strip()

        # Extract confidence
        confidence_match = cls.CONFIDENCE_PATTERN.search(response)
        if confidence_match:
            confidence_text = confidence_match.group(1).strip()
            chain.metadata["confidence_reasoning"] = confidence_text
            # Extract numeric confidence
            numbers = re.findall(r"\d+", confidence_text)
            if numbers:
                chain.final_confidence = min(100, max(0, int(numbers[0])))

        # For ReAct strategy, also parse thought/action/observation cycles
        if strategy == ReasoningStrategy.REACT:
            thoughts = cls.THOUGHT_PATTERN.findall(response)
            actions = cls.ACTION_PATTERN.findall(response)
            observations = cls.OBSERVATION_PATTERN.findall(response)

            for i, (thought, action, obs) in enumerate(
                zip(thoughts, actions + [None] * len(thoughts), observations + [None] * len(thoughts))
            ):
                chain.add_step(
                    ReasoningStep(
                        step_number=i + 1,
                        thought=thought.strip() if thought else "",
                        action=action.strip() if action else None,
                        observation=obs.strip() if obs else None,
                    )
                )

        logger.debug(f"Parsed CoT response: {len(chain.steps)} steps, confidence={chain.final_confidence}")
        return chain

    @classmethod
    def extract_json_from_answer(cls, chain: ReasoningChain) -> Optional[Dict[str, Any]]:
        """Extract JSON from the answer section of a reasoning chain."""
        if not chain.final_answer:
            return None

        answer = chain.final_answer

        # Try to find JSON in the answer
        # First, try the whole answer
        try:
            return json.loads(answer)
        except json.JSONDecodeError:
            pass

        # Try to find JSON block in markdown
        json_match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", answer, re.DOTALL | re.IGNORECASE)
        if json_match:
            try:
                return json.loads(json_match.group(1).strip())
            except json.JSONDecodeError:
                pass

        # Try to find raw JSON object
        json_match = re.search(r"\{.*\}", answer, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(0))
            except json.JSONDecodeError:
                pass

        logger.warning(f"Could not extract JSON from CoT answer: {answer[:200]}...")
        return None


class ChainOfThoughtReasoner:
    """High-level interface for Chain of Thought reasoning."""

    def __init__(
        self,
        llm_call_func,
        default_strategy: ReasoningStrategy = ReasoningStrategy.ZERO_SHOT_COT,
    ):
        """
        Initialize the CoT reasoner.

        Args:
            llm_call_func: Function to call the LLM (e.g., llm_manager.call)
            default_strategy: Default reasoning strategy to use
        """
        self.llm_call = llm_call_func
        self.default_strategy = default_strategy

    def reason(
        self,
        prompt: str,
        strategy: Optional[ReasoningStrategy] = None,
        system_prompt: Optional[str] = None,
        **llm_kwargs,
    ) -> ReasoningChain:
        """
        Perform Chain of Thought reasoning on a prompt.

        Args:
            prompt: The prompt to reason about
            strategy: Reasoning strategy (defaults to instance default)
            system_prompt: Optional system prompt override
            **llm_kwargs: Additional arguments to pass to LLM

        Returns:
            ReasoningChain with parsed reasoning steps and answer
        """
        strategy = strategy or self.default_strategy

        # Wrap prompt with CoT instructions
        cot_prompt = ChainOfThoughtPrompts.wrap_with_cot(prompt, strategy)

        # Use CoT system prompt if not overridden
        if system_prompt is None:
            system_prompt = ChainOfThoughtPrompts.get_cot_system_prompt()

        # Call LLM
        response = self.llm_call(
            prompt=cot_prompt,
            system_prompt=system_prompt,
            **llm_kwargs,
        )

        # Parse response
        chain = ChainOfThoughtParser.parse_response(response, strategy)
        return chain

    def reason_for_exploitation(
        self,
        cve_id: str,
        target: str,
        port: int,
        service: str,
        version: str,
        available_modules: List[str],
        **llm_kwargs,
    ) -> Tuple[ReasoningChain, Optional[Dict[str, Any]]]:
        """
        Perform exploitation planning with CoT reasoning.

        Returns:
            Tuple of (ReasoningChain, parsed exploitation plan dict or None)
        """
        prompt = ChainOfThoughtPrompts.get_exploitation_cot_prompt(
            cve_id=cve_id,
            target=target,
            port=port,
            service=service,
            version=version or "",
            available_modules=available_modules,
        )

        chain = self.reason(prompt, **llm_kwargs)
        plan = ChainOfThoughtParser.extract_json_from_answer(chain)

        return chain, plan

    def reason_for_evaluation(
        self,
        cve_id: str,
        tool_name: str,
        tool_output: str,
        expected_result: str,
        **llm_kwargs,
    ) -> Tuple[ReasoningChain, Optional[Dict[str, Any]]]:
        """
        Perform result evaluation with CoT reasoning.

        Returns:
            Tuple of (ReasoningChain, parsed evaluation dict or None)
        """
        prompt = ChainOfThoughtPrompts.get_evaluation_cot_prompt(
            cve_id=cve_id,
            tool_name=tool_name,
            tool_output=tool_output,
            expected_result=expected_result,
        )

        chain = self.reason(prompt, **llm_kwargs)
        evaluation = ChainOfThoughtParser.extract_json_from_answer(chain)

        return chain, evaluation

    def reason_for_reconnaissance(
        self,
        cve_id: str,
        target: str,
        port: int,
        scan_output: str,
        **llm_kwargs,
    ) -> Tuple[ReasoningChain, Optional[Dict[str, Any]]]:
        """
        Perform reconnaissance analysis with CoT reasoning.

        Returns:
            Tuple of (ReasoningChain, parsed analysis dict or None)
        """
        prompt = ChainOfThoughtPrompts.get_reconnaissance_cot_prompt(
            cve_id=cve_id,
            target=target,
            port=port,
            scan_output=scan_output,
        )

        chain = self.reason(prompt, **llm_kwargs)
        analysis = ChainOfThoughtParser.extract_json_from_answer(chain)

        return chain, analysis
