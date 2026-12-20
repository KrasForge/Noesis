"""
Unit tests for Named Entity Recognition (NER) functionality.
Tests the NER processor and NER-enabled article processor.
"""

import unittest
from datetime import datetime
from unittest.mock import MagicMock, Mock, patch

from src.nlp.ner_processor import NERProcessor, create_ner_processor


class TestNERProcessor(unittest.TestCase):
    """Test cases for the NERProcessor class."""

    def setUp(self):
        """Set up test fixtures."""
        # Mock the transformers pipeline to avoid downloading models
        self.mock_pipeline_patcher = patch("src.nlp.ner_processor.pipeline")
        self.mock_pipeline = self.mock_pipeline_patcher.start()

        # Configure mock pipeline
        self.mock_ner = Mock()
        self.mock_pipeline.return_value = self.mock_ner

        # Create processor instance
        self.processor = NERProcessor(
            model_name="test-model", confidence_threshold=0.7)

    def tearDown(self):
        """Clean up after tests."""
        self.mock_pipeline_patcher.stop()

    def test_processor_initialization(self):
        """Test NER processor initialization."""
        self.assertIsNotNone(self.processor)
        self.assertEqual(self.processor.model_name, "test-model")
        self.assertEqual(self.processor.confidence_threshold, 0.7)
        self.assertIsNotNone(self.processor.ner_pipeline)

        # Check statistics initialization
        self.assertEqual(self.processor.stats["total_texts_processed"], 0)
        self.assertEqual(self.processor.stats["total_entities_extracted"], 0)

    def test_extract_entities_success(self):
        """Test successful entity extraction."""
        # Mock NER pipeline response
        mock_entities = [
            {
                "word": "Apple Inc.",
                "entity_group": "ORG",
                "score": 0.95,
                "start": 0,
                "end": 10,
            },
            {
                "word": "Tim Cook",
                "entity_group": "PER",
                "score": 0.88,
                "start": 11,
                "end": 19,
            },
            {
                "word": "Cupertino",
                "entity_group": "GPE",
                "score": 0.92,
                "start": 23,
                "end": 32,
            },
        ]
        self.mock_ner.return_value = mock_entities

        # Test text
        text = "Apple Inc. CEO Tim Cook announced from Cupertino..."

        # Extract entities
        entities = self.processor.extract_entities(text, "test_article_1")

        # Verify results
        self.assertEqual(len(entities), 3)

        # Check first entity (Apple Inc.)
        apple_entity = entities[0]  # Should be sorted by confidence
        self.assertEqual(apple_entity["text"], "Apple Inc.")
        self.assertEqual(
            apple_entity["type"], "TECHNOLOGY_ORGANIZATION"
        )  # Enhanced type
        self.assertEqual(apple_entity["confidence"], 0.95)
        self.assertIn("extracted_at", apple_entity)

        # Check second entity (Tim Cook)
        tim_entity = next(e for e in entities if e["text"] == "Tim Cook")
        self.assertEqual(tim_entity["type"], "PERSON")
        self.assertEqual(tim_entity["confidence"], 0.88)

        # Check third entity (Cupertino)
        cupertino_entity = next(
            e for e in entities if e["text"] == "Cupertino")
        self.assertEqual(cupertino_entity["type"], "LOCATION")
        self.assertEqual(cupertino_entity["confidence"], 0.92)

        # Check statistics update
        self.assertEqual(self.processor.stats["total_texts_processed"], 1)
        self.assertEqual(self.processor.stats["total_entities_extracted"], 3)

    def test_extract_entities_empty_text(self):
        """Test entity extraction with empty text."""
        entities = self.processor.extract_entities("", "test_article_empty")
        self.assertEqual(len(entities), 0)

        entities = self.processor.extract_entities(None, "test_article_none")
        self.assertEqual(len(entities), 0)

    def test_extract_entities_confidence_filtering(self):
        """Test that low-confidence entities are filtered out."""
        # Mock entities with varying confidence
        mock_entities = [
            {
                "word": "High Confidence Entity",
                "entity_group": "ORG",
                "score": 0.9,  # Above threshold
                "start": 0,
                "end": 20,
            },
            {
                "word": "Low Confidence Entity",
                "entity_group": "PER",
                "score": 0.5,  # Below threshold (0.7)
                "start": 21,
                "end": 42,
            },
        ]
        self.mock_ner.return_value = mock_entities

        entities = self.processor.extract_entities(
            "Test text", "test_article_filter")

        # Only high-confidence entity should remain
        self.assertEqual(len(entities), 1)
        self.assertEqual(entities[0]["text"], "High Confidence Entity")
        self.assertEqual(entities[0]["confidence"], 0.9)

    def test_technology_entity_enhancement(self):
        """Test enhancement of technology-related entities."""
        mock_entities = [
            {
                "word": "artificial intelligence",
                "entity_group": "MISC",
                "score": 0.8,
                "start": 0,
                "end": 21,
            },
            {
                "word": "machine learning",
                "entity_group": "MISC",
                "score": 0.85,
                "start": 25,
                "end": 41,
            },
        ]
        self.mock_ner.return_value = mock_entities

        text = (
            "artificial intelligence and machine learning are transforming industries"
        )
        entities = self.processor.extract_entities(text, "test_tech")

        # Check that technology entities are properly classified
        ai_entity = next(
            e for e in entities if "artificial intelligence" in e["text"])
        ml_entity = next(
            e for e in entities if "machine learning" in e["text"])

        self.assertEqual(ai_entity["type"], "TECHNOLOGY")
        self.assertEqual(ml_entity["type"], "TECHNOLOGY")

    def test_organization_enhancement(self):
        """Test enhancement of organization entities."""
        mock_entities = [
            {
                "word": "Microsoft Corp",
                "entity_group": "ORG",
                "score": 0.9,
                "start": 0,
                "end": 14,
            },
            {
                "word": "Google Inc",
                "entity_group": "ORG",
                "score": 0.88,
                "start": 18,
                "end": 28,
            },
        ]
        self.mock_ner.return_value = mock_entities

        text = "Microsoft Corp and Google Inc announced partnership"
        entities = self.processor.extract_entities(text, "test_orgs")

        # Check that tech organizations are properly classified
        microsoft_entity = next(
            e for e in entities if "Microsoft" in e["text"])
        google_entity = next(e for e in entities if "Google" in e["text"])

        self.assertEqual(microsoft_entity["type"], "TECHNOLOGY_ORGANIZATION")
        self.assertEqual(google_entity["type"], "TECHNOLOGY_ORGANIZATION")

    def test_text_preprocessing(self):
        """Test text preprocessing functionality."""
        # Test with messy text
        messy_text = (
            "This   is    a messy    text with lots   of    whitespace"
        )
        cleaned = self.processor._preprocess_text(messy_text)

        # Should normalize whitespace
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("  ", cleaned)  # No double spaces

        # Test with very long text
        long_text = "This is a very long text. " * 1000
        cleaned_long = self.processor._preprocess_text(long_text)

        # Should be truncated
        self.assertLess(len(cleaned_long), len(long_text))


    def test_text_splitting(self):
        """Test text splitting for long documents."""
        # Create a long text that exceeds max_length
        long_sentences = ["This is sentence number {}.".format(i) for i in range(100)]
        long_text = " ".join(long_sentences)

        chunks = self.processor._split_text(long_text)

        # Should be split into multiple chunks
        self.assertGreater(len(chunks), 1)

        # Each chunk should be reasonably sized
        for chunk in chunks:
            estimated_tokens = len(chunk) // 4
            self.assertLessEqual(estimated_tokens, self.processor.max_length)


    def test_duplicate_entity_filtering(self):
        """Test that duplicate entities are filtered out."""
        mock_entities = [
            {
                "word": "Apple",
                "entity_group": "ORG",
                "score": 0.9,
                "start": 0,
                "end": 5,
            },
            {
                "word": "Apple",  # Duplicate
                "entity_group": "ORG",
                "score": 0.8,
                "start": 10,
                "end": 15,
            },
        ]
        self.mock_ner.return_value = mock_entities

        entities = self.processor.extract_entities(
            "Apple and Apple again", "test_duplicates"
        )

        # Should only have one Apple entity (the higher confidence one)
        self.assertEqual(len(entities), 1)
        self.assertEqual(entities[0]["text"], "Apple")
        self.assertEqual(entities[0]["confidence"], 0.9)


    def test_statistics_tracking(self):
        """Test statistics tracking functionality."""
        # Process multiple texts
        mock_entities_1 = [
            {
                "word": "Entity1",
                "entity_group": "PER",
                "score": 0.8,
                "start": 0,
                "end": 7,
            }
        ]
        mock_entities_2 = [
            {
                "word": "Entity2",
                "entity_group": "ORG",
                "score": 0.9,
                "start": 0,
                "end": 7,
            },
            {
                "word": "Entity3",
                "entity_group": "ORG",
                "score": 0.85,
                "start": 8,
                "end": 15,
            },
        ]

        self.mock_ner.side_effect = [mock_entities_1, mock_entities_2]

        self.processor.extract_entities("Text 1", "article_1")
        self.processor.extract_entities("Text 2", "article_2")

        stats = self.processor.get_statistics()

        self.assertEqual(stats["total_texts_processed"], 2)
        self.assertEqual(stats["total_entities_extracted"], 3)
        self.assertEqual(stats["average_entities_per_text"], 1.5)
        self.assertEqual(stats["entity_type_distribution"]["PERSON"], 1)
        self.assertEqual(stats["entity_type_distribution"]["ORGANIZATION"], 2)


    def test_reset_statistics(self):
        """Test statistics reset functionality."""
        # Process some text first
        mock_entities = [
            {"word": "Test", "entity_group": "PER", "score": 0.8, "start": 0, "end": 4}
        ]
        self.mock_ner.return_value = mock_entities

        self.processor.extract_entities("Test text", "test_article")

        # Verify statistics are not zero
        self.assertGreater(self.processor.stats["total_texts_processed"], 0)

        # Reset and verify
        self.processor.reset_statistics()
        self.assertEqual(self.processor.stats["total_texts_processed"], 0)
        self.assertEqual(self.processor.stats["total_entities_extracted"], 0)


    def test_create_ner_processor_factory(self):
        """Test the factory function for creating NER processors."""
        processor = create_ner_processor(
            model_name="custom-model", confidence_threshold=0.8
        )

        self.assertIsInstance(processor, NERProcessor)
        self.assertEqual(processor.model_name, "custom-model")
        self.assertEqual(processor.confidence_threshold, 0.8)






if __name__ == "__main__":
    unittest.main()
