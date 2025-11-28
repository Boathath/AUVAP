"""
LLM Manager using LiteLLM for unified API access.

Supports multiple providers with flexible configuration:
- OpenAI-compatible endpoints (OpenAI, custom APIs)
- Anthropic Claude
- Ollama (local)
- Google Gemini
- Cohere
- Any LiteLLM-supported provider

Features:
- Dynamic model and endpoint selection
- Automatic fallback between models
- RAG-augmented calling
- JSON response parsing
- Custom headers and parameters
- Rate limiting and retry logic
- Chain of Thought (CoT) reasoning support
"""

import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

try:
    from litellm import acompletion, completion

    LITELLM_AVAILABLE = True
except ImportError:
    LITELLM_AVAILABLE = False
    completion = None  # type: ignore
    acompletion = None  # type: ignore

# Import RAGManager with TYPE_CHECKING to avoid circular imports
from typing import TYPE_CHECKING

from src.config.config_manager import config
from src.utils.logger import logger
from src.llm.nse_integration import NSEIntegration

if TYPE_CHECKING:
    from src.rag.rag_manager import RAGManager


class LLMManager:
    """Manages LLM interactions with flexible provider configuration and fallback support."""

    def __init__(
        self, rag_manager: Optional[Any] = None, model_config: Optional[Dict[str, Any]] = None
    ):
        if not LITELLM_AVAILABLE:
            raise ImportError("LiteLLM not installed. Install with: pip install litellm")

        # Use provided config or fall back to global config
        self.config = model_config or config.get_llm_config()
        self.rag_manager = rag_manager
        self.use_rag = self.config.get("use_rag", True)

        # Get model configuration with enhanced flexibility
        self.default_model = self.config.get("default_model", "gpt-3.5-turbo")
        self.fallback_models = self.config.get("fallback_models", [self.default_model])

        # Global settings
        self.global_settings = self.config.get("global_settings", {})
        self.retry_config = self.config.get("retry", {"max_retries": 3, "retry_delay": 1})

        # Initialize model registry
        self.model_registry = self._build_model_registry()

        logger.info(f"LLMManager initialized with default model: {self.default_model}")
        logger.debug(f"Fallback chain: {' -> '.join(self.fallback_models)}")
        logger.debug(f"Registered {len(self.model_registry)} model configurations")

    def _build_model_registry(self) -> Dict[str, Dict[str, Any]]:
        """Build a registry of all available model configurations.
        
        Simple format: {"models": {"model-name": {...config}}}
        """
        registry = {}

        # Load from models section only - simple and clear
        models_config = self.config.get("models", {})
        for model_name, model_config in models_config.items():
            registry[model_name] = self._normalize_model_config(model_name, model_config)

        return registry

    def _normalize_model_config(
        self, model_name: str, model_config: Dict[str, Any], provider: Optional[str] = None
    ) -> Dict[str, Any]:
        """Normalize model configuration to LiteLLM format."""
        normalized = {
            "model": model_name,
            "provider": model_config.get("provider", provider),
            "temperature": model_config.get(
                "temperature", self.global_settings.get("temperature", 0.7)
            ),
            "max_tokens": model_config.get(
                "max_tokens", self.global_settings.get("max_tokens", 2000)
            ),
            "top_p": model_config.get("top_p", self.global_settings.get("top_p")),
            "frequency_penalty": model_config.get(
                "frequency_penalty", self.global_settings.get("frequency_penalty")
            ),
            "presence_penalty": model_config.get(
                "presence_penalty", self.global_settings.get("presence_penalty")
            ),
            "stop": model_config.get("stop", self.global_settings.get("stop")),
            "stream": model_config.get("stream", self.global_settings.get("stream", False)),
            "timeout": model_config.get("timeout", self.global_settings.get("timeout", 600)),
        }

        # API configuration
        if "api_key" in model_config:
            normalized["api_key"] = model_config["api_key"]
        if "api_base" in model_config:
            normalized["api_base"] = model_config["api_base"]
        if "api_version" in model_config:
            normalized["api_version"] = model_config["api_version"]

        # Custom headers
        if "headers" in model_config:
            normalized["headers"] = model_config["headers"]

        # Provider-specific settings
        if "organization" in model_config:
            normalized["organization"] = model_config["organization"]
        if "project" in model_config:
            normalized["project"] = model_config["project"]

        # Model-specific metadata
        normalized.update(
            {
                "priority": model_config.get("priority", 999),
                "supports_json": model_config.get("supports_json", True),
                "supports_streaming": model_config.get("supports_streaming", True),
                "cost_per_1k_input": model_config.get("cost_per_1k_input"),
                "cost_per_1k_output": model_config.get("cost_per_1k_output"),
            }
        )

        return normalized

    def register_model(self, model_name: str, model_config: Dict[str, Any]) -> None:
        """Register a new model configuration at runtime."""
        normalized_config = self._normalize_model_config(model_name, model_config)
        self.model_registry[model_name] = normalized_config
        logger.info(f"Registered new model: {model_name}")

    def unregister_model(self, model_name: str) -> None:
        """Unregister a model configuration."""
        if model_name in self.model_registry:
            del self.model_registry[model_name]
            logger.info(f"Unregistered model: {model_name}")

    def list_models(self, provider: Optional[str] = None) -> List[str]:
        """List all available models, optionally filtered by provider."""
        if provider:
            return [
                name
                for name, config in self.model_registry.items()
                if config.get("provider") == provider
            ]
        return list(self.model_registry.keys())

    def get_model_info(self, model_name: str) -> Optional[Dict[str, Any]]:
        """Get detailed information about a model."""
        return self.model_registry.get(model_name)

    def set_default_model(self, model_name: str) -> None:
        """Set the default model."""
        if model_name not in self.model_registry:
            raise ValueError(f"Model {model_name} not registered")
        self.default_model = model_name
        logger.info(f"Default model set to: {model_name}")

    def set_fallback_models(self, models: List[str]) -> None:
        """Set the fallback model chain."""
        for model in models:
            if model not in self.model_registry:
                raise ValueError(f"Model {model} not registered")
        self.fallback_models = models
        logger.info(f"Fallback chain set to: {' -> '.join(models)}")

    def call(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
        stream: bool = False,
        **kwargs,
    ) -> Union[str, Any]:
        """
        Call LLM with automatic fallback and flexible configuration.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            model: Specific model to use (otherwise uses default)
            temperature: Temperature override
            max_tokens: Max tokens override
            json_mode: Request JSON response
            stream: Enable streaming response
            **kwargs: Additional LiteLLM parameters

        Returns:
            LLM response text or streaming generator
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
                    stream=stream,
                    **kwargs,
                )

                if response:
                    logger.debug(f"Successfully called model: {model_name}")
                    return response

            except Exception as e:
                logger.warning(f"Model {model_name} failed: {e}")
                continue

        raise RuntimeError(f"All models failed. Tried: {', '.join(models_to_try)}")

    async def acall(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
        stream: bool = False,
        **kwargs,
    ) -> Union[str, Any]:
        """
        Async call LLM with automatic fallback.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            model: Specific model to use
            temperature: Temperature override
            max_tokens: Max tokens override
            json_mode: Request JSON response
            stream: Enable streaming response
            **kwargs: Additional LiteLLM parameters

        Returns:
            LLM response text or streaming generator
        """
        if not acompletion:
            raise RuntimeError("LiteLLM acompletion function not available")

        models_to_try = [model] if model else self.fallback_models

        for model_name in models_to_try:
            try:
                response = await self._acall_model(
                    model_name=model_name,
                    prompt=prompt,
                    system_prompt=system_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    json_mode=json_mode,
                    stream=stream,
                    **kwargs,
                )

                if response:
                    logger.debug(f"Successfully called model: {model_name}")
                    return response

            except Exception as e:
                logger.warning(f"Model {model_name} failed: {e}")
                continue

        raise RuntimeError(f"All models failed. Tried: {', '.join(models_to_try)}")

    def _call_model(
        self,
        model_name: str,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
        stream: bool = False,
        **kwargs,
    ) -> Union[str, Any]:
        """Call a specific model using LiteLLM with enhanced configuration."""
        # Get model config from registry
        model_config = self.model_registry.get(model_name)
        if not model_config:
            raise ValueError(f"No configuration found for model: {model_name}")

        # Build messages
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        # Build base kwargs from model config
        # Construct proper LiteLLM model name using provider
        provider = model_config.get("provider")
        if provider and not model_name.startswith(f"{provider}/"):
            # Extract base model name (remove any existing provider prefix)
            base_model = model_name.split("/")[-1] if "/" in model_name else model_name
            litellm_model_name = f"{provider}/{base_model}"
        else:
            litellm_model_name = model_name
            
        call_kwargs: Dict[str, Any] = {
            "model": litellm_model_name,
            "messages": messages,
            "temperature": (
                temperature if temperature is not None else model_config.get("temperature", 0.7)
            ),
            "max_tokens": (
                max_tokens if max_tokens is not None else model_config.get("max_tokens", 2000)
            ),
        }

        # Add optional parameters from model config
        # Filter out unsupported parameters for Ollama
        provider = model_config.get("provider", "")
        optional_params = ["top_p", "frequency_penalty", "presence_penalty", "stop", "timeout"]
        
        # Parameters not supported by Ollama
        ollama_unsupported_params = {"frequency_penalty", "presence_penalty"}
        
        for param in optional_params:
            if param in model_config and model_config[param] is not None:
                # Skip unsupported parameters for Ollama
                if provider == "ollama" and param in ollama_unsupported_params:
                    logger.debug(f"Skipping unsupported parameter '{param}' for Ollama provider")
                    continue
                call_kwargs[param] = model_config[param]

        # Add user-provided kwargs (override model config)
        call_kwargs.update(kwargs)

        # Handle API configuration
        self._apply_api_config(call_kwargs, model_config)

        # Request JSON mode if supported
        if json_mode and model_config.get("supports_json", True):
            call_kwargs["response_format"] = {"type": "json_object"}

        # Add custom headers
        if "headers" in model_config:
            call_kwargs["extra_headers"] = model_config["headers"]

        # Call LiteLLM with retry logic
        if not completion:
            raise RuntimeError("LiteLLM completion function not available")

        logger.debug(f"Calling {model_name} with {len(messages)} messages")

        max_retries = self.retry_config.get("max_retries", 3)
        retry_delay = self.retry_config.get("retry_delay", 1)

        for attempt in range(max_retries + 1):
            try:
                response = completion(**call_kwargs)  # type: ignore

                # Extract response text with fallback
                if stream:
                    return response  # Return streaming generator
                else:
                    return self._extract_response_content(response, model_name)

            except Exception as e:
                if attempt < max_retries:
                    logger.warning(
                        f"Model {model_name} attempt {attempt + 1} failed: {e}, "
                        f"retrying in {retry_delay}s..."
                    )
                    import time

                    time.sleep(retry_delay)
                    retry_delay *= 2  # Exponential backoff
                else:
                    raise

        # This should never be reached, but add for type checker
        raise RuntimeError(f"Unexpected error in _call_model for {model_name}")

    async def _acall_model(
        self,
        model_name: str,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
        stream: bool = False,
        **kwargs,
    ) -> Union[str, Any]:
        """Async call a specific model using LiteLLM."""
        # Get model config from registry
        model_config = self.model_registry.get(model_name)
        if not model_config:
            raise ValueError(f"No configuration found for model: {model_name}")

        # Build messages
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        # Build base kwargs from model config
        # Construct proper LiteLLM model name using provider
        provider = model_config.get("provider")
        if provider and not model_name.startswith(f"{provider}/"):
            # Extract base model name (remove any existing provider prefix)
            base_model = model_name.split("/")[-1] if "/" in model_name else model_name
            litellm_model_name = f"{provider}/{base_model}"
        else:
            litellm_model_name = model_name
            
        call_kwargs: Dict[str, Any] = {
            "model": litellm_model_name,
            "messages": messages,
            "temperature": (
                temperature if temperature is not None else model_config.get("temperature", 0.7)
            ),
            "max_tokens": (
                max_tokens if max_tokens is not None else model_config.get("max_tokens", 2000)
            ),
        }

        # Add optional parameters from model config
        # Filter out unsupported parameters for Ollama
        provider = model_config.get("provider", "")
        optional_params = ["top_p", "frequency_penalty", "presence_penalty", "stop", "timeout"]
        
        # Parameters not supported by Ollama
        ollama_unsupported_params = {"frequency_penalty", "presence_penalty"}
        
        for param in optional_params:
            if param in model_config and model_config[param] is not None:
                # Skip unsupported parameters for Ollama
                if provider == "ollama" and param in ollama_unsupported_params:
                    logger.debug(f"Skipping unsupported parameter '{param}' for Ollama provider")
                    continue
                call_kwargs[param] = model_config[param]

        # Add user-provided kwargs (override model config)
        call_kwargs.update(kwargs)

        # Handle API configuration
        self._apply_api_config(call_kwargs, model_config)

        # Request JSON mode if supported
        if json_mode and model_config.get("supports_json", True):
            call_kwargs["response_format"] = {"type": "json_object"}

        # Add custom headers
        if "headers" in model_config:
            call_kwargs["extra_headers"] = model_config["headers"]

        # Call LiteLLM async
        if not acompletion:
            raise RuntimeError("LiteLLM acompletion function not available")

        logger.debug(f"Async calling {model_name} with {len(messages)} messages")

        max_retries = self.retry_config.get("max_retries", 3)
        retry_delay = self.retry_config.get("retry_delay", 1)

        for attempt in range(max_retries + 1):
            try:
                response = await acompletion(**call_kwargs)  # type: ignore

                # Extract response text with fallback
                if stream:
                    return response  # Return streaming generator
                else:
                    return self._extract_response_content(response, model_name)

            except Exception as e:
                if attempt < max_retries:
                    logger.warning(
                        f"Model {model_name} attempt {attempt + 1} failed: {e}, "
                        f"retrying in {retry_delay}s..."
                    )
                    import asyncio

                    await asyncio.sleep(retry_delay)
                    retry_delay *= 2  # Exponential backoff
                else:
                    raise

        # This should never be reached, but add for type checker
        raise RuntimeError(f"Unexpected error in _acall_model for {model_name}")

    def _apply_api_config(self, call_kwargs: Dict[str, Any], model_config: Dict[str, Any]) -> None:
        """Apply API configuration to call kwargs."""
        # Handle API key with environment variable substitution
        if "api_key" in model_config:
            api_key = model_config["api_key"]
            if isinstance(api_key, str) and api_key.startswith("${") and api_key.endswith("}"):
                env_var = api_key[2:-1]
                api_key = os.getenv(env_var)
                if not api_key:
                    raise ValueError(f"Environment variable {env_var} not set")

            if api_key and api_key not in ["YOUR_OPENAI_API_KEY", "YOUR_ANTHROPIC_API_KEY"]:
                call_kwargs["api_key"] = api_key

        # Add API configuration
        api_configs = ["api_base", "api_version", "organization", "project"]
        for api_config in api_configs:
            if api_config in model_config and model_config[api_config] is not None:
                call_kwargs[api_config] = model_config[api_config]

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

            logger.debug(f"Successfully parsed JSON with {len(parsed)} keys: {list(parsed.keys())}")
            return parsed
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse JSON response: {e}")
            logger.error(f"JSON string that failed: {json_str[:300]}...")
            logger.debug(f"Full response was: {original_response}")

            # Check if response is just a boolean or number without JSON structure
            response_lower = original_response.strip().lower()
            if response_lower in ["true", "false", "yes", "no", "1", "0"]:
                raise ValueError(
                    "LLM returned primitive value instead of JSON object: "
                    f"{original_response.strip()}"
                )

            # Provide more helpful error message
            if "Expecting property name" in str(e):
                raise ValueError(f"Invalid JSON format - missing quotes around property names: {e}")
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
            response = self.call(prompt="Connection test - respond briefly", model=test_model, max_tokens=50)

            if response and len(response.strip()) > 0:
                logger.info(f"Connection test passed for {test_model}")
                return True

            logger.warning(f"Empty response from {test_model}: {response}")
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
                model_config = self.model_registry.get(model_name)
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

                # Handle API configuration
                self._apply_api_config(kwargs, model_config)

                # Request JSON mode if supported
                if json_mode and model_config.get("supports_json", True):
                    kwargs["response_format"] = {"type": "json_object"}

                # Add custom headers
                if "headers" in model_config:
                    kwargs["extra_headers"] = model_config["headers"]

                # Add litellm settings to drop unsupported parameters for providers like Ollama
                kwargs["litellm_params"] = {"drop_params": True}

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

    def suggest_nse_scripts_for_cve(
        self, cve_id: str, service: str, port: str, version: Optional[str] = None
    ) -> List[str]:
        """Suggest NSE scripts using NSE integration."""
        return NSEIntegration.suggest_nse_scripts_for_cve(cve_id, service, port, version or "")
    
    def generate_nse_scan_command(
        self, cve_id: str, target: str, port: str, service: str, version: Optional[str] = None
    ) -> Dict[str, Any]:
        """Generate NSE scan command using NSE integration."""
        return NSEIntegration.generate_nse_scan_command(cve_id, target, port, service, version or "")

    # ==========================================================================
    # CHAIN OF THOUGHT (CoT) REASONING METHODS
    # ==========================================================================

    def call_with_cot(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
        **kwargs,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Call LLM with Chain of Thought reasoning enabled.

        Wraps the prompt with CoT instructions and parses the structured response.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt (defaults to CoT system prompt)
            model: Specific model to use
            temperature: Temperature override
            max_tokens: Max tokens override
            json_mode: Request JSON response
            **kwargs: Additional LiteLLM parameters

        Returns:
            Tuple of (extracted answer, full parsed CoT result dict)
        """
        # Import here to avoid circular imports
        from src.llm.chain_of_thought import (
            ChainOfThoughtParser,
            ChainOfThoughtPrompts,
            ReasoningStrategy,
        )

        # Wrap prompt with CoT instructions
        cot_prompt = ChainOfThoughtPrompts.wrap_with_cot(prompt, ReasoningStrategy.ZERO_SHOT_COT)

        # Use CoT system prompt if not provided
        if system_prompt is None:
            system_prompt = ChainOfThoughtPrompts.get_cot_system_prompt()

        # Call LLM
        response = self.call(
            prompt=cot_prompt,
            system_prompt=system_prompt,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=False,  # CoT responses are structured but not pure JSON
            **kwargs,
        )

        # Parse the CoT response
        chain = ChainOfThoughtParser.parse_response(response, ReasoningStrategy.ZERO_SHOT_COT)

        # Build result dict
        result = {
            "raw_response": response,
            "thinking": chain.metadata.get("thinking", ""),
            "answer": chain.final_answer or "",
            "confidence": chain.final_confidence,
            "confidence_reasoning": chain.metadata.get("confidence_reasoning", ""),
            "steps": [s.to_dict() for s in chain.steps],
        }

        # Extract answer (or full response if no answer section found)
        answer = chain.final_answer if chain.final_answer else response

        return answer, result

    def call_with_cot_json(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        **kwargs,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Call LLM with CoT reasoning and extract JSON from the answer.

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt
            model: Specific model to use
            **kwargs: Additional parameters

        Returns:
            Tuple of (parsed JSON dict, full CoT result dict)
        """
        from src.llm.chain_of_thought import ChainOfThoughtParser, ReasoningChain, ReasoningStrategy

        answer, cot_result = self.call_with_cot(
            prompt=prompt,
            system_prompt=system_prompt,
            model=model,
            **kwargs,
        )

        # Create a minimal chain for JSON extraction
        chain = ReasoningChain(strategy=ReasoningStrategy.ZERO_SHOT_COT)
        chain.final_answer = answer

        # Try to extract JSON from the answer
        json_result = ChainOfThoughtParser.extract_json_from_answer(chain)

        if json_result is None:
            # Fallback: try to parse the raw answer as JSON
            try:
                json_result = self.parse_json_response(answer)
            except (ValueError, json.JSONDecodeError):
                json_result = {}
                logger.warning("Could not extract JSON from CoT answer")

        return json_result, cot_result

    def call_with_cot_rag(
        self,
        prompt: str,
        cve_id: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        rag_manager: Optional["RAGManager"] = None,
        **kwargs,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Call LLM with both CoT reasoning and RAG context.

        Combines Chain of Thought for better reasoning with RAG for relevant context.

        Args:
            prompt: User prompt
            cve_id: CVE ID for context filtering
            system_prompt: Optional system prompt
            model: Specific model to use
            rag_manager: Optional RAG manager override
            **kwargs: Additional parameters

        Returns:
            Tuple of (extracted answer, full CoT result dict)
        """
        manager = rag_manager or self.rag_manager

        # Get RAG context if available
        if self.use_rag and manager:
            logger.debug("Retrieving RAG context for CoT call...")
            context_str = manager.get_relevant_context(
                query=prompt, cve_id=cve_id, n_results=self.config.get("rag_context_k", 5)
            )

            # Augment prompt with context
            augmented_prompt = f"""# Relevant Context from Previous Analysis:
{context_str}

# Current Analysis Task:
{prompt}
"""
        else:
            augmented_prompt = prompt

        # Call with CoT
        answer, cot_result = self.call_with_cot(
            prompt=augmented_prompt,
            system_prompt=system_prompt,
            model=model,
            **kwargs,
        )

        # Log to RAG
        if manager:
            manager.add_llm_call(
                cve_id=cve_id,
                prompt=prompt,
                response=answer,
                model=model or self.default_model,
            )

        return answer, cot_result

    def get_cot_reasoner(self) -> "ChainOfThoughtReasoner":
        """
        Get a ChainOfThoughtReasoner instance configured for this LLMManager.

        Returns:
            ChainOfThoughtReasoner with self.call as the LLM function
        """
        from src.llm.chain_of_thought import ChainOfThoughtReasoner

        return ChainOfThoughtReasoner(llm_call_func=self.call)
