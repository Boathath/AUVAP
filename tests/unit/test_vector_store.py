import pytest
from unittest.mock import MagicMock, patch
from pathlib import Path


class TestVectorStore:
    """Test VectorStore with mocked ChromaDB"""
    
    @pytest.fixture
    def mock_chromadb_modules(self):
        """Mock chromadb modules before import"""
        mock_chromadb = MagicMock()
        mock_settings = MagicMock()
        
        with patch.dict('sys.modules', {
            'chromadb': mock_chromadb,
            'chromadb.config': MagicMock(Settings=mock_settings)
        }):
            # Set CHROMADB_AVAILABLE to True
            with patch('src.rag.vector_store.CHROMADB_AVAILABLE', True):
                with patch('src.rag.vector_store.chromadb', mock_chromadb):
                    with patch('src.rag.vector_store.Settings', mock_settings):
                        yield mock_chromadb, mock_settings
    
    @pytest.fixture
    def vector_store(self, tmp_path, mock_chromadb_modules):
        """Create a VectorStore with mocked ChromaDB"""
        mock_chromadb, mock_settings = mock_chromadb_modules
        
        # Mock the client
        mock_client = MagicMock()
        mock_chromadb.PersistentClient.return_value = mock_client
        
        from src.rag.vector_store import VectorStore
        
        persist_dir = tmp_path / "chroma"
        store = VectorStore(persist_directory=persist_dir)
        
        return store
    
    def test_init(self, vector_store, tmp_path):
        """Test VectorStore initialization"""
        assert vector_store.persist_directory == tmp_path / "chroma"
        assert vector_store.client is not None
        assert isinstance(vector_store._collections, dict)
    
    def test_get_or_create_collection(self, vector_store):
        """Test getting or creating a collection"""
        mock_collection = MagicMock()
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        collection = vector_store.get_or_create_collection("test_collection")
        
        assert collection == mock_collection
        assert "test_collection" in vector_store._collections
        
        # Calling again should return cached version
        collection2 = vector_store.get_or_create_collection("test_collection")
        assert collection2 == mock_collection
        # Should only have called get_or_create_collection once
        assert vector_store.client.get_or_create_collection.call_count == 1
    
    def test_add_document(self, vector_store):
        """Test adding a document"""
        mock_collection = MagicMock()
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        vector_store.add_document(
            collection_name="test_collection",
            doc_id="doc1",
            text="Test document content",
            metadata={"type": "test", "cve_id": "CVE-2021-1234"}
        )
        
        # Verify collection.add was called
        mock_collection.add.assert_called_once()
        call_kwargs = mock_collection.add.call_args.kwargs
        
        assert "doc1" in call_kwargs['ids']
        assert "Test document content" in call_kwargs['documents']
        assert call_kwargs['metadatas'][0]['type'] == 'test'
    
    def test_search(self, vector_store):
        """Test searching documents"""
        mock_collection = MagicMock()
        mock_collection.query.return_value = {
            'ids': [['doc1', 'doc2']],
            'documents': [['Document 1', 'Document 2']],
            'metadatas': [[{'type': 'test1'}, {'type': 'test2'}]],
            'distances': [[0.1, 0.2]]
        }
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        results = vector_store.search(
            collection_name="test_collection",
            query="test query",
            n_results=2
        )
        
        assert len(results) == 2
        # Check returned fields match actual implementation
        assert results[0]['document'] == 'Document 1'
        assert results[0]['metadata']['type'] == 'test1'
        assert results[0]['distance'] == 0.1
    
    def test_search_with_filter(self, vector_store):
        """Test searching with metadata filter"""
        mock_collection = MagicMock()
        mock_collection.query.return_value = {
            'ids': [['doc1']],
            'documents': [['Filtered doc']],
            'metadatas': [[{'cve_id': 'CVE-2021-1234'}]],
            'distances': [[0.05]]
        }
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        results = vector_store.search(
            collection_name="test_collection",
            query="test",
            n_results=1,
            filter_metadata={"cve_id": "CVE-2021-1234"}
        )
        
        assert len(results) == 1
        
        # Verify where clause was passed to query
        call_kwargs = mock_collection.query.call_args.kwargs
        assert 'where' in call_kwargs
        assert call_kwargs['where'] == {"cve_id": "CVE-2021-1234"}
    
    def test_search_empty_results(self, vector_store):
        """Test search with no results"""
        mock_collection = MagicMock()
        mock_collection.query.return_value = {
            'ids': [[]],
            'documents': [[]],
            'metadatas': [[]],
            'distances': [[]]
        }
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        results = vector_store.search(
            collection_name="test_collection",
            query="nonexistent",
            n_results=5
        )
        
        assert results == []
    
    def test_delete_document(self, vector_store):
        """Test deleting a document"""
        mock_collection = MagicMock()
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        vector_store.delete_document("test_collection", "doc1")
        
        # Should call collection.delete
        mock_collection.delete.assert_called_once_with(ids=["doc1"])
    
    def test_get_collection_count(self, vector_store):
        """Test getting collection count"""
        mock_collection = MagicMock()
        mock_collection.count.return_value = 42
        vector_store.client.get_or_create_collection.return_value = mock_collection
        
        count = vector_store.get_collection_count("test_collection")
        
        assert count == 42
        mock_collection.count.assert_called_once()
    
    def test_init_without_chromadb(self, tmp_path):
        """Test initialization failure when ChromaDB not available"""
        with patch('src.rag.vector_store.CHROMADB_AVAILABLE', False):
            from src.rag.vector_store import VectorStore
            
            with pytest.raises(ImportError, match="ChromaDB not installed"):
                VectorStore(persist_directory=tmp_path / "chroma")
    
    def test_default_persist_directory(self, mock_chromadb_modules):
        """Test default persist directory"""
        mock_chromadb, _ = mock_chromadb_modules
        mock_chromadb.PersistentClient.return_value = MagicMock()
        
        from src.rag.vector_store import VectorStore
        
        store = VectorStore()
        
        # Should create default directory
        assert "data" in str(store.persist_directory)
        assert "chroma" in str(store.persist_directory)
