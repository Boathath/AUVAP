"""
LLM Manager using LiteLLM for unified API access.

Supports multiple providers:
- Ollama (local, default)
- OpenAI
- Anthropic

Features:
- Automatic fallback between models
- RAG-augmented calling
- JSON response parsing
"""

import json
import re
from typing import Any, Dict, List, Optional

try:
    from litellm import completion

    LITELLM_AVAILABLE = True
except ImportError:
    LITELLM_AVAILABLE = False
    completion = None  # type: ignore

# Import RAGManager with TYPE_CHECKING to avoid circular imports
from typing import TYPE_CHECKING

from src.config.config_manager import config
from src.utils.logger import logger

if TYPE_CHECKING:
    from src.rag.rag_manager import RAGManager


class LLMManager:
    """Manages LLM interactions with fallback and RAG support."""

    def __init__(self, rag_manager: Optional[Any] = None):
        if not LITELLM_AVAILABLE:
            raise ImportError(
                "LiteLLM not installed. Install with: pip install litellm"
            )

        self.config = config.get_llm_config()
        self.rag_manager = rag_manager
        self.use_rag = self.config.get("use_rag", True)

        # Get model configuration
        self.default_model = config.get_default_model()
        self.fallback_models = config.get_fallback_models()

        logger.info(f"LLMManager initialized with default model: {self.default_model}")
        logger.debug(f"Fallback chain: {' -> '.join(self.fallback_models)}")

    def call(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> str:
        """
        Call LLM with automatic fallback.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            model: Specific model to use (otherwise uses default)
            temperature: Temperature override
            max_tokens: Max tokens override
            json_mode: Request JSON response

        Returns:
            LLM response text
        """
        models_to_try = [model] if model else self.fallback_models

        for model_name in models_to_try:
            try:
                if not completion:
                    raise RuntimeError("LiteLLM completion function not available")

                response = self._call_model(
                    model_name=model_name,
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    json_mode=json_mode,
                )

                if response:
                    logger.debug(f"Successfully called model: {model_name}")
                    return response

            except Exception as e:
                logger.warning(f"Model {model_name} failed: {e}")
                continue

        raise RuntimeError(f"All models failed. Tried: {', '.join(models_to_try)}")

    def _extract_response_content(self, response: Any, model_name: str) -> str:
        """Extract content from LiteLLM response with fallback handling."""
        try:
            # Try standard OpenAI-style response format
            if hasattr(response, "choices") and response.choices:  # type: ignore
                choice = response.choices[0]  # type: ignore
                if hasattr(choice, "message") and hasattr(
                    choice.message, "content"
                ):  # type: ignore
                    return choice.message.content or ""  # type: ignore

            # Fallback for other response types
            return str(response)

        except Exception as e:
            logger.warning(f"Failed to extract response from {model_name}: {e}")
            return ""

    def _call_model(
        self,
        model_name: str,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> str:
        """Call a specific model using LiteLLM."""
        # Get model config
        model_config = config.get_model_config(model_name)
        if not model_config:
            raise ValueError(f"No configuration found for model: {model_name}")

        # Build messages
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        # Build kwargs
        kwargs: Dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature or model_config.get("temperature", 0.1),
            "max_tokens": max_tokens or model_config.get("max_tokens", 2000),
        }

        # Add API key if needed
        if (
            "api_key" in model_config
            and model_config["api_key"] != "YOUR_OPENAI_API_KEY"
            and model_config["api_key"] != "YOUR_ANTHROPIC_API_KEY"
        ):
            kwargs["api_key"] = model_config["api_key"]

        # Add API base for Ollama
        if "api_base" in model_config:
            kwargs["api_base"] = model_config["api_base"]

        # Request JSON mode if supported
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        # Call LiteLLM
        if not completion:
            raise RuntimeError("LiteLLM completion function not available")

        logger.debug(f"Calling {model_name} with {len(messages)} messages")
        response = completion(**kwargs)  # type: ignore

        # Extract response text with fallback
        return self._extract_response_content(response, model_name)

    def call_with_rag(
        self,
        prompt: str,
        cve_id: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        json_mode: bool = False,
        rag_manager: Optional["RAGManager"] = None,
    ) -> str:
        """
        Call LLM with RAG-augmented context.

        Args:
            prompt: User prompt
            cve_id: CVE ID for context filtering
            system_prompt: Optional system prompt
            model: Specific model to use
            json_mode: Request JSON response
            rag_manager: Optional RAG manager override

        Returns:
            LLM response text
        """
        manager = rag_manager or self.rag_manager

        if not self.use_rag or not manager:
            return self.call(
                prompt=prompt,
                system_prompt=system_prompt,
                model=model,
                json_mode=json_mode,
            )

        # Get relevant context
        logger.debug("Retrieving RAG context...")
        # Note: get_relevant_context returns a string in the current implementation,
        # but the prompt implies it returns a list of dicts.
        # The existing get_relevant_context in RAGManager returns a formatted string.
        # However, the prompt asks to implement _format_rag_context.
        # Let's check RAGManager.get_relevant_context again.
        # It returns a string: return "\n".join(contexts)

        # So I will use the existing get_relevant_context which returns a string.
        # But to follow the prompt strictly, I should probably use _format_rag_context
        # if I can get raw results.
        # RAGManager.get_relevant_context does the formatting internally.
        # I will stick to using RAGManager.get_relevant_context as it is implemented,
        # but I will add _format_rag_context as a helper if I ever need to format raw list.
        # Actually, let's just use the string returned by RAGManager.

        context_str = manager.get_relevant_context(
            query=prompt, cve_id=cve_id, n_results=self.config.get("rag_context_k", 5)
        )

        # Augment prompt with context
        augmented_prompt = f"""# Relevant Context:
{context_str}

# Current Query:
{prompt}
"""

        logger.debug("Added context to prompt")

        response = self.call(
            prompt=augmented_prompt,
            system_prompt=system_prompt,
            model=model,
            json_mode=json_mode,
        )

        # Log call to RAG
        if manager:
            manager.add_llm_call(
                cve_id=cve_id,
                prompt=prompt,
                response=response,
                model=model or self.default_model,
            )

        return response

    def _format_rag_context(self, context: List[dict]) -> str:
        """Format RAG context for prompt injection (Helper method)."""
        lines = ["[Previous findings and patterns:]"]
        for item in context:
            content = item.get("content", "") or item.get("document", "")
            lines.append(f"- {content}")
        return "\n".join(lines)

    def parse_json_response(self, response: str) -> Dict[str, Any]:
        """
        Parse JSON from LLM response.

        Handles markdown code blocks and raw JSON.

        Args:
            response: LLM response text

        Returns:
            Parsed JSON dictionary
        """
        original_response = response
        json_str = ""

        # Try to extract JSON from markdown code block (more flexible pattern)
        json_match = re.search(
            r"```(?:json)?\s*\n?(.*?)\n?```", response, re.DOTALL | re.IGNORECASE
        )
        if json_match:
            json_str = json_match.group(1).strip()
        else:
            # Try to find JSON object in response
            json_match = re.search(r"\{.*\}", response, re.DOTALL)
            if json_match:
                json_str = json_match.group(0).strip()
            else:
                json_str = response.strip()

        # Clean up common issues
        json_str = json_str.strip()

        # Debug logging
        logger.debug(f"Attempting to parse JSON: {json_str[:200]}...")

        try:
            parsed = json.loads(json_str)
            
            # Ensure we got a dictionary, not a primitive
            if not isinstance(parsed, dict):
                logger.warning(
                    f"LLM returned non-dict JSON: {type(parsed).__name__} - {str(parsed)[:100]}"
                )
                raise ValueError(
                    f"Expected JSON object/dictionary, got {type(parsed).__name__}: {parsed}"
                )
            
            logger.debug(
                f"Successfully parsed JSON with {len(parsed)} keys: {list(parsed.keys())}"
            )
            return parsed
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse JSON response: {e}")
            logger.error(f"JSON string that failed: {json_str[:300]}...")
            logger.debug(f"Full response was: {original_response}")

            # Check if response is just a boolean or number without JSON structure
            response_lower = original_response.strip().lower()
            if response_lower in ['true', 'false', 'yes', 'no', '1', '0']:
                raise ValueError(
                    f"LLM returned primitive value instead of JSON object: {original_response.strip()}"
                )

            # Provide more helpful error message
            if "Expecting property name" in str(e):
                raise ValueError(
                    f"Invalid JSON format - missing quotes around property names: {e}"
                )
            elif "Expecting ':' delimiter" in str(e):
                raise ValueError(f"Invalid JSON format - missing colon delimiter: {e}")
            elif "Unterminated string" in str(e):
                raise ValueError(f"Invalid JSON format - unclosed string: {e}")
            else:
                raise ValueError(f"Invalid JSON in LLM response: {e}")

    def test_connection(self, model: Optional[str] = None) -> bool:
        """
        Test connection to LLM.

        Args:
            model: Specific model to test (default: default_model)

        Returns:
            True if connection successful
        """
        test_model = model or self.default_model

        try:
            response = self.call(
                prompt="Respond with 'OK'", model=test_model, max_tokens=10
            )

            if response and "OK" in response.upper():
                logger.info(f"Connection test passed for {test_model}")
                return True

            logger.warning(f"Unexpected response from {test_model}: {response}")
            return False

        except Exception as e:
            logger.error(f"Connection test failed for {test_model}: {e}")
            return False

    def call_with_history(
        self,
        messages: List[Dict[str, str]],
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> str:
        """
        Call LLM with a list of messages (history).

        Args:
            messages: List of message dicts (role, content)
            model: Specific model to use
            temperature: Temperature override
            max_tokens: Max tokens override
            json_mode: Request JSON response

        Returns:
            LLM response text
        """
        models_to_try = [model] if model else self.fallback_models

        for model_name in models_to_try:
            try:
                # Get model config
                model_config = config.get_model_config(model_name)
                if not model_config:
                    logger.warning(f"No configuration found for model: {model_name}")
                    continue

                # Build kwargs
                kwargs: Dict[str, Any] = {
                    "model": model_name,
                    "messages": messages,
                    "temperature": temperature or model_config.get("temperature", 0.1),
                    "max_tokens": max_tokens or model_config.get("max_tokens", 2000),
                }

                # Add API key if needed
                if (
                    "api_key" in model_config
                    and model_config["api_key"] != "YOUR_OPENAI_API_KEY"
                    and model_config["api_key"] != "YOUR_ANTHROPIC_API_KEY"
                ):
                    kwargs["api_key"] = model_config["api_key"]

                # Add API base for Ollama
                if "api_base" in model_config:
                    kwargs["api_base"] = model_config["api_base"]

                # Request JSON mode if supported
                if json_mode:
                    kwargs["response_format"] = {"type": "json_object"}

                # Call LiteLLM
                if not completion:
                    logger.warning("LiteLLM completion function not available")
                    continue

                logger.debug(f"Calling {model_name} with {len(messages)} messages")
                response = completion(**kwargs)  # type: ignore

                # Extract response text with fallback
                content = self._extract_response_content(response, model_name)
                if content:
                    return content
                else:
                    continue

            except Exception as e:
                logger.warning(f"Model {model_name} failed: {e}")
                continue

        raise RuntimeError(f"All models failed. Tried: {', '.join(models_to_try)}")
