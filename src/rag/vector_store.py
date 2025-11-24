"""
Vector store implementation using ChromaDB for RAG system.

Stores and retrieves context including:
- Verification results
- Tool outputs
- False positives
- Historical exploit data
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, TYPE_CHECKING

from src.utils.logger import logger

if TYPE_CHECKING:
    import chromadb

try:
    import chromadb
    from chromadb.config import Settings
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False
    chromadb = None  # type: ignore
    Settings = None  # type: ignore


class VectorStore:
    """Vector database for storing and retrieving pentest context."""
    
    def __init__(self, persist_directory: Optional[Path] = None):
        if not CHROMADB_AVAILABLE:
            raise ImportError(
                "ChromaDB not installed. Install with: pip install chromadb"
            )
        
        if persist_directory is None:
            persist_directory = Path(__file__).parent.parent.parent / "data" / "vector_store"
        
        self.persist_directory = persist_directory
        self.persist_directory.mkdir(parents=True, exist_ok=True)
        
        # Initialize ChromaDB client
        self.client = chromadb.PersistentClient(  # type: ignore
            path=str(self.persist_directory),
            settings=Settings(  # type: ignore
                anonymized_telemetry=False,
                allow_reset=True
            )
        )
        
        # Collections for different data types
        self._collections: Dict[str, Any] = {}
        
        logger.debug(f"VectorStore initialized at {persist_directory}")
    
    def get_or_create_collection(self, collection_name: str) -> Any:
        """Get or create a ChromaDB collection."""
        if collection_name not in self._collections:
            self._collections[collection_name] = self.client.get_or_create_collection(
                name=collection_name,
                metadata={"hnsw:space": "cosine"}
            )
            logger.debug(f"Collection '{collection_name}' ready")
        
        return self._collections[collection_name]
    
    def add_document(
        self,
        collection_name: str,
        doc_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Add a document to the vector store."""
        collection = self.get_or_create_collection(collection_name)
        
        # Filter out None values from metadata as ChromaDB doesn't accept them
        clean_metadata = {}
        if metadata:
            clean_metadata = {k: v for k, v in metadata.items() if v is not None}
        
        try:
            collection.add(
                ids=[doc_id],
                documents=[text],
                metadatas=[clean_metadata]
            )
            logger.debug(f"Added document {doc_id} to {collection_name}")
        except Exception as e:
            logger.error(f"Failed to add document to vector store: {e}")
            raise
    
    def search(
        self,
        collection_name: str,
        query: str,
        n_results: int = 5,
        filter_metadata: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Search for similar documents."""
        collection = self.get_or_create_collection(collection_name)
        
        try:
            results = collection.query(
                query_texts=[query],
                n_results=n_results,
                where=filter_metadata
            )
            
            # Format results
            formatted_results = []
            if results and results.get('documents'):
                for i, doc in enumerate(results['documents'][0]):
                    result = {
                        'document': doc,
                        'metadata': results['metadatas'][0][i] if results.get('metadatas') else {},
                        'distance': results['distances'][0][i] if results.get('distances') else None
                    }
                    formatted_results.append(result)
            
            logger.debug(f"Found {len(formatted_results)} results for query in {collection_name}")
            return formatted_results
            
        except Exception as e:
            logger.error(f"Search failed: {e}")
            return []
    
    def delete_document(self, collection_name: str, doc_id: str) -> None:
        """Delete a document from the vector store."""
        collection = self.get_or_create_collection(collection_name)
        
        try:
            collection.delete(ids=[doc_id])
            logger.debug(f"Deleted document {doc_id} from {collection_name}")
        except Exception as e:
            logger.error(f"Failed to delete document: {e}")
            raise
    
    def get_collection_count(self, collection_name: str) -> int:
        """Get number of documents in a collection."""
        collection = self.get_or_create_collection(collection_name)
        return collection.count()
    
    def clear_collection(self, collection_name: str) -> None:
        """Clear all documents from a collection."""
        try:
            self.client.delete_collection(name=collection_name)
            self._collections.pop(collection_name, None)
            logger.info(f"Cleared collection: {collection_name}")
        except Exception as e:
            logger.error(f"Failed to clear collection: {e}")
            raise
    
    def list_collections(self) -> List[str]:
        """List all collection names."""
        collections = self.client.list_collections()
        return [c.name for c in collections]
