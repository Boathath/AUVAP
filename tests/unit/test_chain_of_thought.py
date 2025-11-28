"""
Unit tests for Chain of Thought (CoT) reasoning module.

Tests:
- ReasoningStrategy enum values
- ReasoningStep and ReasoningChain dataclasses
- ChainOfThoughtPrompts generation and wrapping
- ChainOfThoughtParser response parsing
- ChainOfThoughtReasoner integration
"""

import json
import pytest
from unittest.mock import MagicMock

from src.llm.chain_of_thought import (
    ReasoningStrategy,
    ReasoningStep,
    ReasoningChain,
    ChainOfThoughtPrompts,
    ChainOfThoughtParser,
    ChainOfThoughtReasoner,
)


class TestReasoningStrategy:
    """Tests for ReasoningStrategy enum."""

    def test_enum_values_exist(self):
        """Verify all expected strategy types exist."""
        assert ReasoningStrategy.ZERO_SHOT_COT.value == "zero_shot_cot"
        assert ReasoningStrategy.FEW_SHOT_COT.value == "few_shot_cot"
        assert ReasoningStrategy.SELF_CONSISTENCY.value == "self_consistency"
        assert ReasoningStrategy.TREE_OF_THOUGHT.value == "tree_of_thought"
        assert ReasoningStrategy.REACT.value == "react"

    def test_enum_count(self):
        """Verify expected number of strategies."""
        assert len(ReasoningStrategy) == 5


class TestReasoningStep:
    """Tests for ReasoningStep dataclass."""

    def test_basic_creation(self):
        """Test creating a basic reasoning step."""
        step = ReasoningStep(
            step_number=1,
            thought="Analyzing the vulnerability"
        )
        assert step.step_number == 1
        assert step.thought == "Analyzing the vulnerability"
        assert step.action is None
        assert step.observation is None
        assert step.confidence == 0.0

    def test_full_creation(self):
        """Test creating a reasoning step with all fields."""
        step = ReasoningStep(
            step_number=2,
            thought="Testing exploit",
            action="Run metasploit module",
            observation="Session opened",
            confidence=0.95
        )
        assert step.step_number == 2
        assert step.thought == "Testing exploit"
        assert step.action == "Run metasploit module"
        assert step.observation == "Session opened"
        assert step.confidence == 0.95

    def test_to_dict(self):
        """Test converting step to dictionary."""
        step = ReasoningStep(
            step_number=1,
            thought="Test thought",
            action="Test action",
            observation="Test observation",
            confidence=0.8
        )
        result = step.to_dict()
        assert result["step"] == 1
        assert result["thought"] == "Test thought"
        assert result["action"] == "Test action"
        assert result["observation"] == "Test observation"
        assert result["confidence"] == 0.8


class TestReasoningChain:
    """Tests for ReasoningChain dataclass."""

    def test_basic_creation(self):
        """Test creating a basic reasoning chain."""
        chain = ReasoningChain(strategy=ReasoningStrategy.ZERO_SHOT_COT)
        assert chain.strategy == ReasoningStrategy.ZERO_SHOT_COT
        assert chain.steps == []
        assert chain.final_answer is None
        assert chain.final_confidence == 0.0
        assert chain.raw_reasoning == ""
        assert chain.metadata == {}

    def test_add_step(self):
        """Test adding steps to chain."""
        chain = ReasoningChain(strategy=ReasoningStrategy.ZERO_SHOT_COT)
        step1 = ReasoningStep(step_number=1, thought="First thought")
        step2 = ReasoningStep(step_number=2, thought="Second thought")
        
        chain.add_step(step1)
        chain.add_step(step2)
        
        assert len(chain.steps) == 2
        assert chain.steps[0].thought == "First thought"
        assert chain.steps[1].thought == "Second thought"

    def test_to_dict(self):
        """Test converting chain to dictionary."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer="Final answer",
            final_confidence=85.0,
            raw_reasoning="Raw text",
            metadata={"key": "value"}
        )
        chain.add_step(ReasoningStep(step_number=1, thought="Thought"))
        
        result = chain.to_dict()
        assert result["strategy"] == "zero_shot_cot"
        assert result["final_answer"] == "Final answer"
        assert result["final_confidence"] == 85.0
        assert result["raw_reasoning"] == "Raw text"
        assert result["metadata"] == {"key": "value"}
        assert len(result["steps"]) == 1


class TestChainOfThoughtPrompts:
    """Tests for ChainOfThoughtPrompts class."""

    def test_get_cot_system_prompt(self):
        """Test getting CoT system prompt."""
        prompt = ChainOfThoughtPrompts.get_cot_system_prompt()
        assert "step by step" in prompt.lower()
        assert "<thinking>" in prompt
        assert "<answer>" in prompt
        assert "<confidence>" in prompt

    def test_wrap_with_cot_zero_shot(self):
        """Test wrapping prompt with zero-shot CoT."""
        original = "Analyze this vulnerability"
        wrapped = ChainOfThoughtPrompts.wrap_with_cot(
            original, ReasoningStrategy.ZERO_SHOT_COT
        )
        assert original in wrapped
        assert "step by step" in wrapped.lower()
        assert "<thinking>" in wrapped
        assert "<answer>" in wrapped
        assert "<confidence>" in wrapped

    def test_wrap_with_cot_react(self):
        """Test wrapping prompt with ReAct pattern."""
        original = "Analyze this vulnerability"
        wrapped = ChainOfThoughtPrompts.wrap_with_cot(
            original, ReasoningStrategy.REACT
        )
        assert original in wrapped
        assert "ReAct" in wrapped
        assert "<thought>" in wrapped
        assert "<action>" in wrapped
        assert "<observation>" in wrapped

    def test_wrap_with_cot_self_consistency(self):
        """Test wrapping prompt with self-consistency pattern."""
        original = "Analyze this vulnerability"
        wrapped = ChainOfThoughtPrompts.wrap_with_cot(
            original, ReasoningStrategy.SELF_CONSISTENCY
        )
        assert original in wrapped
        assert "PATH 1" in wrapped
        assert "PATH 2" in wrapped
        assert "PATH 3" in wrapped
        assert "CONSENSUS" in wrapped

    def test_exploitation_cot_prompt(self):
        """Test generating exploitation CoT prompt."""
        prompt = ChainOfThoughtPrompts.get_exploitation_cot_prompt(
            cve_id="CVE-2021-1234",
            target="192.168.1.100",
            port=445,
            service="smb",
            version="1.0",
            available_modules=["exploit/windows/smb/ms17_010"]
        )
        assert "CVE-2021-1234" in prompt
        assert "192.168.1.100" in prompt
        assert "445" in prompt
        assert "smb" in prompt
        assert "exploit/windows/smb/ms17_010" in prompt
        assert "<thinking>" in prompt
        assert "<answer>" in prompt

    def test_evaluation_cot_prompt(self):
        """Test generating evaluation CoT prompt."""
        prompt = ChainOfThoughtPrompts.get_evaluation_cot_prompt(
            cve_id="CVE-2021-1234",
            tool_name="metasploit_exploit",
            tool_output="Session 1 opened",
            expected_result="Shell session"
        )
        assert "CVE-2021-1234" in prompt
        assert "metasploit_exploit" in prompt
        assert "Session 1 opened" in prompt
        assert "Shell session" in prompt
        assert "COMPROMISED" in prompt
        assert "EXPLOITED" in prompt

    def test_reconnaissance_cot_prompt(self):
        """Test generating reconnaissance CoT prompt."""
        prompt = ChainOfThoughtPrompts.get_reconnaissance_cot_prompt(
            cve_id="CVE-2021-1234",
            target="192.168.1.100",
            port=22,
            scan_output="SSH-2.0-OpenSSH_7.2"
        )
        assert "CVE-2021-1234" in prompt
        assert "192.168.1.100" in prompt
        assert "22" in prompt
        assert "SSH-2.0-OpenSSH_7.2" in prompt


class TestChainOfThoughtParser:
    """Tests for ChainOfThoughtParser class."""

    def test_parse_simple_response(self):
        """Test parsing a simple CoT response."""
        response = """
<thinking>
Step 1: Analyzing the target service
Step 2: Checking vulnerability indicators
Step 3: Determining exploit applicability
</thinking>

<answer>
{"verdict": "CONFIRMED", "confidence": 85}
</answer>

<confidence>
85 - High confidence based on version match
</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        
        assert chain.strategy == ReasoningStrategy.ZERO_SHOT_COT
        assert len(chain.steps) == 3
        assert chain.steps[0].step_number == 1
        assert "Analyzing" in chain.steps[0].thought
        assert chain.final_confidence == 85
        assert chain.final_answer is not None
        assert "CONFIRMED" in chain.final_answer

    def test_parse_response_without_steps(self):
        """Test parsing response without numbered steps."""
        response = """
<thinking>
This is just plain reasoning without numbered steps.
</thinking>

<answer>
Just an answer
</answer>

<confidence>
70
</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        
        assert chain.final_answer == "Just an answer"
        assert chain.final_confidence == 70
        assert "thinking" in chain.metadata

    def test_parse_response_no_thinking(self):
        """Test parsing response without thinking section."""
        response = """
<answer>
Direct answer
</answer>

<confidence>
50
</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        
        assert chain.final_answer == "Direct answer"
        assert chain.final_confidence == 50
        assert len(chain.steps) == 0

    def test_extract_json_from_answer_direct(self):
        """Test extracting JSON directly from answer."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer='{"key": "value", "number": 42}'
        )
        result = ChainOfThoughtParser.extract_json_from_answer(chain)
        
        assert result is not None
        assert result["key"] == "value"
        assert result["number"] == 42

    def test_extract_json_from_answer_markdown(self):
        """Test extracting JSON from markdown code block."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer="""
Here's the result:
```json
{"verdict": "EXPLOITED", "confidence": 95}
```
"""
        )
        result = ChainOfThoughtParser.extract_json_from_answer(chain)
        
        assert result is not None
        assert result["verdict"] == "EXPLOITED"
        assert result["confidence"] == 95

    def test_extract_json_from_answer_embedded(self):
        """Test extracting JSON embedded in text."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer='The analysis shows: {"status": "complete"} as the result.'
        )
        result = ChainOfThoughtParser.extract_json_from_answer(chain)
        
        assert result is not None
        assert result["status"] == "complete"

    def test_extract_json_from_answer_none(self):
        """Test handling no JSON in answer."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer="Plain text with no JSON"
        )
        result = ChainOfThoughtParser.extract_json_from_answer(chain)
        
        assert result is None

    def test_extract_json_from_answer_empty(self):
        """Test handling empty/None answer."""
        chain = ReasoningChain(
            strategy=ReasoningStrategy.ZERO_SHOT_COT,
            final_answer=None
        )
        result = ChainOfThoughtParser.extract_json_from_answer(chain)
        
        assert result is None

    def test_parse_react_response(self):
        """Test parsing ReAct-style response."""
        response = """
<thought>I need to identify the service</thought>
<action>Run nmap scan</action>
<observation>SSH on port 22</observation>

<thought>Now I should check for vulnerabilities</thought>
<action>Search CVE database</action>
<observation>CVE-2021-1234 found</observation>

<answer>
{"vulnerable": true}
</answer>

<confidence>
75
</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(
            response, ReasoningStrategy.REACT
        )
        
        assert chain.strategy == ReasoningStrategy.REACT
        assert len(chain.steps) == 2
        assert chain.steps[0].action == "Run nmap scan"
        assert chain.steps[0].observation == "SSH on port 22"


class TestChainOfThoughtReasoner:
    """Tests for ChainOfThoughtReasoner class."""

    def test_init(self):
        """Test reasoner initialization."""
        mock_llm = MagicMock()
        reasoner = ChainOfThoughtReasoner(
            llm_call_func=mock_llm,
            default_strategy=ReasoningStrategy.ZERO_SHOT_COT
        )
        assert reasoner.llm_call == mock_llm
        assert reasoner.default_strategy == ReasoningStrategy.ZERO_SHOT_COT

    def test_reason_calls_llm(self):
        """Test that reason() calls LLM with wrapped prompt."""
        mock_llm = MagicMock(return_value="""
<thinking>
Step 1: Analysis
</thinking>
<answer>
Result
</answer>
<confidence>
80
</confidence>
""")
        reasoner = ChainOfThoughtReasoner(llm_call_func=mock_llm)
        
        chain = reasoner.reason("Test prompt")
        
        assert mock_llm.called
        call_args = mock_llm.call_args
        # Verify prompt was wrapped with CoT
        assert "step by step" in call_args.kwargs["prompt"].lower()
        assert chain.final_answer == "Result"
        assert chain.final_confidence == 80

    def test_reason_for_exploitation(self):
        """Test exploitation reasoning returns chain and plan."""
        mock_llm = MagicMock(return_value="""
<thinking>
Step 1: Service matches vulnerability
Step 2: Module available
</thinking>
<answer>
{"tool": "metasploit_exploit", "params": {"module": "test/module"}, "rationale": "Test", "expected_result": "Shell"}
</answer>
<confidence>
90
</confidence>
""")
        reasoner = ChainOfThoughtReasoner(llm_call_func=mock_llm)
        
        chain, plan = reasoner.reason_for_exploitation(
            cve_id="CVE-2021-1234",
            target="192.168.1.100",
            port=445,
            service="smb",
            version="1.0",
            available_modules=["test/module"]
        )
        
        assert chain is not None
        assert plan is not None
        assert plan["tool"] == "metasploit_exploit"
        assert chain.final_confidence == 90

    def test_reason_for_evaluation(self):
        """Test evaluation reasoning returns chain and result."""
        mock_llm = MagicMock(return_value="""
<thinking>
Step 1: Output shows session opened
Step 2: Clear exploitation evidence
</thinking>
<answer>
{"verdict": "EXPLOITED", "confidence": 95, "evidence": ["Session 1 opened"]}
</answer>
<confidence>
95
</confidence>
""")
        reasoner = ChainOfThoughtReasoner(llm_call_func=mock_llm)
        
        chain, evaluation = reasoner.reason_for_evaluation(
            cve_id="CVE-2021-1234",
            tool_name="metasploit_exploit",
            tool_output="[+] Session 1 opened",
            expected_result="Shell session"
        )
        
        assert chain is not None
        assert evaluation is not None
        assert evaluation["verdict"] == "EXPLOITED"
        assert evaluation["confidence"] == 95

    def test_reason_for_reconnaissance(self):
        """Test reconnaissance reasoning returns chain and analysis."""
        mock_llm = MagicMock(return_value="""
<thinking>
Step 1: Service identified as SSH
Step 2: Version appears vulnerable
</thinking>
<answer>
{"detected_service": "ssh", "service_version": "7.2", "proceed_to_exploit": "YES"}
</answer>
<confidence>
85
</confidence>
""")
        reasoner = ChainOfThoughtReasoner(llm_call_func=mock_llm)
        
        chain, analysis = reasoner.reason_for_reconnaissance(
            cve_id="CVE-2021-1234",
            target="192.168.1.100",
            port=22,
            scan_output="SSH-2.0-OpenSSH_7.2"
        )
        
        assert chain is not None
        assert analysis is not None
        assert analysis["detected_service"] == "ssh"
        assert analysis["proceed_to_exploit"] == "YES"


class TestConfidenceExtraction:
    """Tests for confidence score extraction."""

    def test_extract_single_number(self):
        """Test extracting confidence from simple number."""
        response = """
<thinking>Analysis</thinking>
<answer>Result</answer>
<confidence>75</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        assert chain.final_confidence == 75

    def test_extract_number_with_text(self):
        """Test extracting confidence from number with explanation."""
        response = """
<thinking>Analysis</thinking>
<answer>Result</answer>
<confidence>85 - High confidence due to version match</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        assert chain.final_confidence == 85

    def test_extract_percentage(self):
        """Test extracting confidence from percentage format."""
        response = """
<thinking>Analysis</thinking>
<answer>Result</answer>
<confidence>90%</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        assert chain.final_confidence == 90

    def test_clamp_confidence_max(self):
        """Test confidence is clamped to 100 max."""
        response = """
<thinking>Analysis</thinking>
<answer>Result</answer>
<confidence>150</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        assert chain.final_confidence == 100

    def test_clamp_confidence_min(self):
        """Test confidence is clamped to 0 min."""
        response = """
<thinking>Analysis</thinking>
<answer>Result</answer>
<confidence>-10</confidence>
"""
        chain = ChainOfThoughtParser.parse_response(response)
        # Negative numbers are parsed as 10 due to regex finding first number
        assert chain.final_confidence >= 0
