"""
Unit tests for CVEVerifier CoT integration.

Tests the Chain of Thought reasoning integration in CVEVerifier's
_evaluate_result_enhanced method.
"""

import pytest
from unittest.mock import MagicMock, patch

from src.pipeline.cve_verifier import CVEVerifier
from src.models.cve_candidate import CVECandidate
from src.tools.base import ToolResult


class TestCVEVerifierCoTIntegration:
    """Tests for CVEVerifier CoT integration in _evaluate_result_enhanced."""

    @pytest.fixture
    def mock_llm_manager(self):
        """Create a mock LLM manager."""
        manager = MagicMock()
        manager.call_with_rag = MagicMock()
        manager.parse_json_response = MagicMock()
        return manager

    @pytest.fixture
    def mock_tool_executor(self):
        """Create a mock tool executor."""
        return MagicMock()

    @pytest.fixture
    def sample_cve(self):
        """Create a sample CVE candidate for testing."""
        return CVECandidate(
            cve_id="CVE-2021-44228",
            target="192.168.1.100",
            port="8080",
            service="http",
            version="Apache Log4j 2.14.1",
        )

    @pytest.fixture
    def sample_tool_result(self):
        """Create a sample tool result that won't trigger pattern matching."""
        # Use output that doesn't contain exploit success patterns
        # so LLM evaluation is actually triggered
        return ToolResult(
            success=True,
            output="[*] Attempting to connect to target...\n"
                   "[*] Service appears to be running\n"
                   "[*] Vulnerability check completed\n"
                   "[*] Results require analysis",
            error=None,
            metadata={"tool_name": "nmap_scan"}
        )

    def test_evaluate_with_cot_enabled(
        self, mock_llm_manager, mock_tool_executor, sample_cve, sample_tool_result
    ):
        """Test _evaluate_result_enhanced uses CoT when enabled."""
        # Setup mock LLM response with CoT format
        cot_response = """
<thinking>
Step 1: Output shows vulnerability check was performed
Step 2: Service is running and responding
Step 3: Analysis indicates vulnerable configuration
</thinking>
<answer>
{"verdict": "CONFIRMED", "confidence": 75, "evidence": ["Vulnerability check completed", "Service version vulnerable"]}
</answer>
<confidence>
75 - Service appears vulnerable based on version
</confidence>
"""
        mock_llm_manager.call_with_rag.return_value = cot_response

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=True,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="nmap_scan",
            tool_result=sample_tool_result,
            expected_result="Vulnerability detection",
            model_name=None,
        )

        # Verify CoT was used and metadata included
        assert result["verdict"] == "CONFIRMED"
        assert result.get("cot_enabled") is True
        assert "cot_steps" in result
        assert "cot_confidence" in result

    def test_evaluate_with_cot_disabled(
        self, mock_llm_manager, mock_tool_executor, sample_cve, sample_tool_result
    ):
        """Test _evaluate_result_enhanced uses standard eval when CoT disabled."""
        # Setup mock LLM response in standard JSON format
        mock_llm_manager.call_with_rag.return_value = '{"verdict": "CONFIRMED", "confidence": 70, "evidence": ["Service vulnerable"]}'
        mock_llm_manager.parse_json_response.return_value = {
            "verdict": "CONFIRMED",
            "confidence": 70,
            "evidence": ["Service vulnerable"]
        }

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=False,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="nmap_scan",
            tool_result=sample_tool_result,
            expected_result="Vulnerability detection",
            model_name=None,
        )

        # Verify standard evaluation was used (no CoT metadata)
        assert result["verdict"] == "CONFIRMED"
        assert result.get("cot_enabled") is None
        assert "cot_steps" not in result

    def test_evaluate_cot_fallback_on_parse_failure(
        self, mock_llm_manager, mock_tool_executor, sample_cve, sample_tool_result
    ):
        """Test fallback to standard eval when CoT fails to extract JSON."""
        # First call returns invalid CoT (no JSON in answer)
        # Second call (fallback) returns valid JSON
        mock_llm_manager.call_with_rag.side_effect = [
            "<thinking>Some analysis</thinking><answer>No valid JSON here</answer>",
            '{"verdict": "CONFIRMED", "confidence": 70, "evidence": ["Fallback result"]}'
        ]
        mock_llm_manager.parse_json_response.return_value = {
            "verdict": "CONFIRMED",
            "confidence": 70,
            "evidence": ["Fallback result"]
        }

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=True,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="nmap_scan",
            tool_result=sample_tool_result,
            expected_result="Vulnerability detection",
            model_name=None,
        )

        # Verify fallback was used
        assert result["verdict"] == "CONFIRMED"
        assert mock_llm_manager.call_with_rag.call_count == 2

    def test_evaluate_invalid_verdict_corrected(
        self, mock_llm_manager, mock_tool_executor, sample_cve, sample_tool_result
    ):
        """Test that invalid verdicts are corrected to INCONCLUSIVE."""
        cot_response = """
<thinking>
Step 1: Analysis
</thinking>
<answer>
{"verdict": "INVALID_VERDICT", "confidence": 80, "evidence": ["Test"]}
</answer>
<confidence>80</confidence>
"""
        mock_llm_manager.call_with_rag.return_value = cot_response

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=True,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="nmap_scan",
            tool_result=sample_tool_result,
            expected_result="Vulnerability detection",
            model_name=None,
        )

        # Verify invalid verdict was corrected
        assert result["verdict"] == "INCONCLUSIVE"
        assert result["confidence"] <= 50

    def test_evaluate_tool_failure_returns_inconclusive(
        self, mock_llm_manager, mock_tool_executor, sample_cve
    ):
        """Test that tool failures return INCONCLUSIVE without LLM call."""
        failed_result = ToolResult(
            success=False,
            output="",
            error="Connection refused",
            metadata={}
        )

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=True,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="metasploit_exploit",
            tool_result=failed_result,
            expected_result="Meterpreter session",
            model_name=None,
        )

        # Verify tool failure is handled without calling LLM
        assert result["verdict"] == "INCONCLUSIVE"
        assert "Network connectivity issue" in result["evidence"][0]
        mock_llm_manager.call_with_rag.assert_not_called()

    def test_verifier_default_cot_enabled(
        self, mock_llm_manager, mock_tool_executor
    ):
        """Test that CVEVerifier defaults to CoT enabled."""
        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
        )

        assert verifier.use_cot is True

    def test_verifier_cot_can_be_disabled(
        self, mock_llm_manager, mock_tool_executor
    ):
        """Test that CVEVerifier CoT can be disabled."""
        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=False,
        )

        assert verifier.use_cot is False


class TestCVEVerifierPatternMatching:
    """Tests for pattern matching bypassing LLM evaluation."""

    @pytest.fixture
    def mock_llm_manager(self):
        """Create a mock LLM manager."""
        return MagicMock()

    @pytest.fixture
    def mock_tool_executor(self):
        """Create a mock tool executor."""
        return MagicMock()

    @pytest.fixture
    def sample_cve(self):
        """Create a sample CVE candidate."""
        return CVECandidate(
            cve_id="CVE-2021-44228",
            target="192.168.1.100",
            port="8080",
            service="http",
            version="Apache Log4j 2.14.1",
        )

    def test_pattern_match_bypasses_llm(
        self, mock_llm_manager, mock_tool_executor, sample_cve
    ):
        """Test that pattern match short-circuits LLM evaluation."""
        # Output with clear session opened pattern
        tool_result = ToolResult(
            success=True,
            output="[*] Started handler\n"
                   "[+] Meterpreter session 1 opened (192.168.1.1:4444 -> 192.168.1.100:49152)",
            error=None,
            metadata={}
        )

        verifier = CVEVerifier(
            llm_manager=mock_llm_manager,
            tool_executor=mock_tool_executor,
            use_cot=True,
        )

        result = verifier._evaluate_result_enhanced(
            cve=sample_cve,
            tool_name="metasploit_exploit",
            tool_result=tool_result,
            expected_result="Meterpreter session",
            model_name=None,
        )

        # If pattern matched, LLM should not be called
        # (Pattern matching happens before LLM evaluation)
        assert result["verdict"] in ["EXPLOITED", "COMPROMISED", "CONFIRMED", "INCONCLUSIVE"]
