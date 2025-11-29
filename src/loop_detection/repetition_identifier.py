"""
Repetition Identifier: Detects and prevents strategy loops using embedding similarity.

Implements the Repetition Identifier module from AutoPentester (arXiv:2510.05605).
Reduces looping by 90.5% by detecting semantic similarity in command/output pairs.
"""

import numpy as np
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

from src.utils.logger import logger

# Handle optional sentence-transformers dependency
SentenceTransformer = None
SENTENCE_TRANSFORMERS_AVAILABLE = False

try:
    from sentence_transformers import SentenceTransformer as _SentenceTransformer
    SentenceTransformer = _SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    logger.warning(
        "sentence-transformers not installed. "
        "Loop detection will use fallback string matching."
    )


@dataclass
class LoopDetectionResult:
    """Result of loop detection check."""

    is_loop: bool
    similarity_score: float
    retry_count: int
    force_new_strategy: bool
    escalation_requested: bool


class RepetitionIdentifier:
    """
    Detects repetitive patterns in pentesting attempts.

    Uses sentence embeddings to identify semantically similar command/output pairs
    that indicate the LLM is stuck in a loop. When loops are detected, forces
    strategy changes or escalates to human operators.
    """

    # Thresholds from AutoPentester paper (Section 4.3)
    SIMILARITY_THRESHOLD = 0.85  # Cosine similarity threshold
    MAX_RETRIES = 3  # Maximum retries before escalation

    def __init__(self, embedding_model: str = "all-MiniLM-L6-v2"):
        """
        Initialize with sentence transformer for embeddings.

        Args:
            embedding_model: Name of the sentence-transformer model to use.
                           Defaults to 'all-MiniLM-L6-v2' for speed/quality balance.
        """
        self.embedding_model_name = embedding_model
        self._embedding_model = None
        self.history_buffer: List[Dict[str, Any]] = []
        self.retry_counters: Dict[str, int] = {}

        if SENTENCE_TRANSFORMERS_AVAILABLE and SentenceTransformer is not None:
            try:
                self._embedding_model = SentenceTransformer(embedding_model)
                logger.info(f"RepetitionIdentifier initialized with {embedding_model}")
            except Exception as e:
                logger.warning(f"Failed to load embedding model: {e}")
                self._embedding_model = None
        else:
            logger.info(
                "RepetitionIdentifier initialized with fallback string matching"
            )

    @property
    def embedding_model(self) -> Optional[Any]:
        """Lazy-load the embedding model."""
        return self._embedding_model

    def _compute_embedding(self, text: str) -> Optional[np.ndarray]:
        """Compute embedding for text using sentence transformer."""
        if self._embedding_model is not None:
            embedding = self._embedding_model.encode(text)
            # Convert to numpy array if it's a tensor
            if hasattr(embedding, "numpy"):
                return embedding.numpy()
            return np.asarray(embedding)
        return None

    def _compute_string_similarity(self, text1: str, text2: str) -> float:
        """
        Fallback string similarity using Jaccard similarity on tokens.

        Args:
            text1: First text string
            text2: Second text string

        Returns:
            Similarity score between 0 and 1
        """
        tokens1 = set(text1.lower().split())
        tokens2 = set(text2.lower().split())

        if not tokens1 or not tokens2:
            return 0.0

        intersection = tokens1 & tokens2
        union = tokens1 | tokens2

        return len(intersection) / len(union) if union else 0.0

    def check_for_loop(
        self,
        command: str,
        output: str,
        strategy: str,
        cve_id: str
    ) -> LoopDetectionResult:
        """
        Check if current attempt is similar to previous attempts.

        Args:
            command: The generated command string
            output: The tool output from previous execution
            strategy: The strategic goal (e.g., "Exploit CVE-2021-44790")
            cve_id: CVE identifier for tracking

        Returns:
            LoopDetectionResult with detection status and actions
        """
        # Create composite text of command + output + strategy
        current_text = f"{strategy} | {command} | {output[:500]}"

        # Compute embedding or use fallback
        current_embedding = self._compute_embedding(current_text)

        # Check against history
        max_similarity = 0.0
        most_similar_idx = -1

        for idx, entry in enumerate(self.history_buffer):
            # Skip entries from different CVEs (different contexts)
            if entry["cve_id"] != cve_id:
                continue

            # Calculate similarity
            if current_embedding is not None and entry.get("embedding") is not None:
                # Use cosine similarity for embeddings
                similarity = float(
                    np.dot(current_embedding, entry["embedding"]) / (
                        np.linalg.norm(current_embedding) *
                        np.linalg.norm(entry["embedding"])
                    )
                )
            else:
                # Fallback to string similarity
                entry_text = (
                    f"{entry['strategy']} | {entry['command']} | "
                    f"{entry['output'][:500]}"
                )
                similarity = self._compute_string_similarity(current_text, entry_text)

            if similarity > max_similarity:
                max_similarity = similarity
                most_similar_idx = idx

        # Determine if this is a loop
        is_loop = max_similarity > self.SIMILARITY_THRESHOLD

        # Get retry count for this CVE
        retry_key = f"{cve_id}:{strategy}"
        retry_count = self.retry_counters.get(retry_key, 0)

        # Build result
        result = LoopDetectionResult(
            is_loop=is_loop,
            similarity_score=max_similarity,
            retry_count=retry_count,
            force_new_strategy=False,
            escalation_requested=False
        )

        if is_loop:
            logger.warning(
                f"Loop detected for {cve_id} (similarity: {max_similarity:.2f}, "
                f"retry: {retry_count}/{self.MAX_RETRIES})"
            )

            # Increment retry counter
            self.retry_counters[retry_key] = retry_count + 1

            if retry_count >= self.MAX_RETRIES:
                # Force completely new strategy
                result.force_new_strategy = True
                result.escalation_requested = True
                logger.error(
                    f"Max retries exceeded for {cve_id}. "
                    f"Forcing new strategy and requesting human escalation."
                )
            else:
                logger.info(
                    f"Retry {retry_count}/{self.MAX_RETRIES} for {cve_id}. "
                    f"Will adjust strategy."
                )

        # Add to history buffer (keep last 10 entries)
        self.history_buffer.append({
            "cve_id": cve_id,
            "command": command,
            "output": output,
            "strategy": strategy,
            "embedding": current_embedding
        })

        # Maintain buffer size
        if len(self.history_buffer) > 10:
            self.history_buffer.pop(0)

        return result

    def get_retry_count(self, cve_id: str, strategy: str) -> int:
        """
        Get current retry count for a CVE-strategy pair.

        Args:
            cve_id: CVE identifier
            strategy: Strategy description

        Returns:
            Current retry count
        """
        key = f"{cve_id}:{strategy}"
        return self.retry_counters.get(key, 0)

    def reset_retry_counter(self, cve_id: str, strategy: str) -> None:
        """
        Reset retry counter after successful execution.

        Args:
            cve_id: CVE identifier
            strategy: Strategy description
        """
        key = f"{cve_id}:{strategy}"
        if key in self.retry_counters:
            del self.retry_counters[key]
            logger.info(f"Reset retry counter for {cve_id}")

    def clear_history(self, cve_id: Optional[str] = None) -> None:
        """
        Clear history buffer for a CVE or all CVEs.

        Args:
            cve_id: Optional CVE identifier. If None, clears all history.
        """
        if cve_id:
            self.history_buffer = [
                entry for entry in self.history_buffer
                if entry["cve_id"] != cve_id
            ]
            # Clear retry counters for this CVE
            keys_to_remove = [
                key for key in self.retry_counters
                if key.startswith(f"{cve_id}:")
            ]
            for key in keys_to_remove:
                del self.retry_counters[key]
        else:
            self.history_buffer.clear()
            self.retry_counters.clear()

        logger.info(f"Cleared repetition history for {cve_id or 'all CVEs'}")

    def get_loop_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about loop detection.

        Returns:
            Dictionary with loop detection statistics
        """
        return {
            "history_buffer_size": len(self.history_buffer),
            "active_retry_counters": len(self.retry_counters),
            "retry_counts": dict(self.retry_counters),
            "cves_in_history": list(set(
                entry["cve_id"] for entry in self.history_buffer
            )),
            "embedding_available": self._embedding_model is not None
        }
