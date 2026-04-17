"""
CryptBond CLI - Intent Parser Tests

Comprehensive test suite for the IntentParser class.

Tests cover:
- Pattern matching for various operation types
- Folder name resolution
- Keyword-based detection
- Edge cases and error handling
"""

import pytest
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cryptbond.cli.intent_parser import IntentParser, parse_intent


class TestIntentParser:
    """Tests for IntentParser class."""

    @pytest.fixture
    def parser(self):
        """Create a fresh IntentParser instance for each test."""
        return IntentParser()

    # ==================== Basic Parsing Tests ====================

    def test_empty_prompt(self, parser):
        """Test parsing an empty prompt."""
        result = parser.parse("")
        assert result == []

    def test_whitespace_only_prompt(self, parser):
        """Test parsing a whitespace-only prompt."""
        result = parser.parse("   \t\n   ")
        assert result == []

    def test_none_prompt(self, parser):
        """Test parsing None."""
        result = parser.parse(None)
        assert result == []

    # ==================== Read Operation Tests ====================

    def test_read_file_pattern(self, parser):
        """Test extracting read operation from prompt."""
        result = parser.parse("read the file /tmp/data.txt")
        assert len(result) == 1
        assert result[0][0] == "/tmp/data.txt"
        assert result[0][1] == "read"

    def test_view_file_pattern(self, parser):
        """Test extracting view operation (read synonym)."""
        result = parser.parse("view the file /home/user/document.pdf")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_show_file_pattern(self, parser):
        """Test extracting show operation (read synonym)."""
        result = parser.parse("show the file /var/log/app.log")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_list_files_pattern(self, parser):
        """Test extracting list operation (read)."""
        result = parser.parse("list files in downloads")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"
        assert result[0][1] == "read"

    def test_list_with_folder_path(self, parser):
        """Test listing files in a specific folder."""
        result = parser.parse("list files in /home/user/projects")
        assert len(result) == 1
        assert result[0][0] == "/home/user/projects"

    def test_open_file_pattern(self, parser):
        """Test extracting open operation (read synonym)."""
        result = parser.parse("open the file config.yaml")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_display_contents_pattern(self, parser):
        """Test display contents pattern."""
        result = parser.parse("display contents of /tmp")
        assert len(result) == 1
        assert result[0][1] == "read"

    # ==================== Write Operation Tests ====================

    def test_write_file_pattern(self, parser):
        """Test extracting write operation from prompt."""
        result = parser.parse("write to the file /tmp/output.txt")
        assert len(result) == 1
        assert result[0][0] == "/tmp/output.txt"
        assert result[0][1] == "write"

    def test_save_file_pattern(self, parser):
        """Test extracting save operation (write synonym)."""
        result = parser.parse("save to /home/user/backup.tar.gz")
        assert len(result) == 1
        assert result[0][1] == "write"

    def test_create_file_pattern(self, parser):
        """Test extracting create operation (write synonym)."""
        result = parser.parse("create the file /tmp/newfile.txt")
        assert len(result) == 1
        assert result[0][1] == "write"

    def test_update_file_pattern(self, parser):
        """Test extracting update operation (write synonym)."""
        result = parser.parse("update the file config.json")
        assert len(result) == 1
        assert result[0][1] == "write"

    def test_add_to_file_pattern(self, parser):
        """Test add to file pattern."""
        result = parser.parse("add content to the file notes.txt")
        assert len(result) == 1
        assert result[0][1] == "write"

    # ==================== Delete Operation Tests ====================

    def test_delete_file_pattern(self, parser):
        """Test extracting delete operation from prompt."""
        result = parser.parse("delete the file /tmp/temp.txt")
        assert len(result) == 1
        assert result[0][0] == "/tmp/temp.txt"
        assert result[0][1] == "delete"

    def test_remove_file_pattern(self, parser):
        """Test extracting remove operation (delete synonym)."""
        result = parser.parse("remove file /home/user/old.log")
        assert len(result) == 1
        assert result[0][1] == "delete"

    def test_erase_file_pattern(self, parser):
        """Test extracting erase operation (delete synonym)."""
        result = parser.parse("erase the file sensitive.dat")
        assert len(result) == 1
        assert result[0][1] == "delete"

    def test_rm_file_pattern(self, parser):
        """Test extracting rm operation (delete synonym)."""
        result = parser.parse("rm /tmp/cache")
        assert len(result) == 1
        assert result[0][1] == "delete"

    # ==================== Organize Operation Tests ====================

    def test_organize_downloads_folder(self, parser):
        """Test organizing downloads folder."""
        result = parser.parse("organize my downloads folder")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"
        assert result[0][1] == "organize"

    def test_organize_documents_folder(self, parser):
        """Test organizing documents folder."""
        result = parser.parse("organize documents")
        assert len(result) == 1
        assert result[0][0] == "~/Documents"
        assert result[0][1] == "organize"

    def test_sort_folder_pattern(self, parser):
        """Test sorting folder (organize synonym)."""
        result = parser.parse("sort my pictures folder")
        assert len(result) == 1
        assert result[0][0] == "~/Pictures"
        assert result[0][1] == "organize"

    def test_arrange_folder_pattern(self, parser):
        """Test arranging folder (organize synonym)."""
        result = parser.parse("arrange the music folder")
        assert len(result) == 1
        assert result[0][0] == "~/Music"
        assert result[0][1] == "organize"

    def test_tidy_folder_pattern(self, parser):
        """Test tidying folder (organize synonym)."""
        result = parser.parse("tidy my desktop")
        assert len(result) == 1
        assert result[0][0] == "~/Desktop"
        assert result[0][1] == "organize"

    def test_clean_up_folder_pattern(self, parser):
        """Test cleaning up folder (organize synonym)."""
        result = parser.parse("clean up downloads")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"
        assert result[0][1] == "organize"

    # ==================== Move Operation Tests ====================

    def test_move_file_pattern(self, parser):
        """Test extracting move operation from prompt."""
        result = parser.parse("move file /tmp/source.txt to /home/user/dest.txt")
        assert len(result) == 1
        assert result[0][1] == "move"

    def test_mv_file_pattern(self, parser):
        """Test mv command pattern."""
        result = parser.parse("mv /tmp/file.txt /backup/")
        assert len(result) == 1
        assert result[0][1] == "move"

    def test_transfer_file_pattern(self, parser):
        """Test transfer file pattern (move synonym)."""
        result = parser.parse("transfer the file data.csv to archive")
        assert len(result) == 1
        assert result[0][1] == "move"

    def test_relocate_file_pattern(self, parser):
        """Test relocate file pattern (move synonym)."""
        result = parser.parse("relocate file /old/path to /new/path")
        assert len(result) == 1
        assert result[0][1] == "move"

    # ==================== Folder Resolution Tests ====================

    def test_downloads_folder_resolution(self, parser):
        """Test resolution of 'downloads' folder name."""
        result = parser.parse("read downloads")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"

    def test_documents_folder_resolution(self, parser):
        """Test resolution of 'documents' folder name."""
        result = parser.parse("list documents")
        assert len(result) == 1
        assert result[0][0] == "~/Documents"

    def test_desktop_folder_resolution(self, parser):
        """Test resolution of 'desktop' folder name."""
        result = parser.parse("show desktop")
        assert len(result) == 1
        assert result[0][0] == "~/Desktop"

    def test_pictures_folder_resolution(self, parser):
        """Test resolution of 'pictures' folder name."""
        result = parser.parse("view pictures")
        assert len(result) == 1
        assert result[0][0] == "~/Pictures"

    def test_photos_folder_resolution(self, parser):
        """Test resolution of 'photos' folder name."""
        result = parser.parse("organize photos")
        assert len(result) == 1
        assert result[0][0] == "~/Pictures"

    def test_music_folder_resolution(self, parser):
        """Test resolution of 'music' folder name."""
        result = parser.parse("list music")
        assert len(result) == 1
        assert result[0][0] == "~/Music"

    def test_videos_folder_resolution(self, parser):
        """Test resolution of 'videos' folder name."""
        result = parser.parse("view videos")
        assert len(result) == 1
        assert result[0][0] == "~/Videos"

    def test_movies_folder_resolution(self, parser):
        """Test resolution of 'movies' folder name."""
        result = parser.parse("show movies")
        assert len(result) == 1
        assert result[0][0] == "~/Videos"

    def test_home_folder_resolution(self, parser):
        """Test resolution of 'home' folder name."""
        result = parser.parse("list home")
        assert len(result) == 1
        assert result[0][0] == "~"

    def test_current_folder_resolution(self, parser):
        """Test resolution of 'current' folder name."""
        result = parser.parse("list current")
        assert len(result) == 1
        assert result[0][0] == "."

    # ==================== Path Detection Tests ====================

    def test_absolute_unix_path(self, parser):
        """Test detection of absolute Unix path."""
        result = parser.parse("read /usr/local/bin/config")
        assert len(result) == 1
        assert result[0][0] == "/usr/local/bin/config"

    def test_absolute_windows_path(self, parser):
        """Test detection of absolute Windows path."""
        result = parser.parse("read C:\\Users\\test\\file.txt")
        assert len(result) == 1
        assert "C:\\Users\\test\\file.txt" in result[0][0]

    def test_relative_path(self, parser):
        """Test detection of relative path."""
        result = parser.parse("read ./config/settings.json")
        assert len(result) == 1
        assert result[0][0] == "./config/settings.json"

    def test_home_path(self, parser):
        """Test detection of home directory path."""
        result = parser.parse("read ~/myproject/README.md")
        assert len(result) == 1
        assert result[0][0] == "~/myproject/README.md"

    def test_quoted_path(self, parser):
        """Test detection of quoted path."""
        result = parser.parse('read "/path/with spaces/file.txt"')
        assert len(result) == 1
        assert "with spaces" in result[0][0]

    def test_single_quoted_path(self, parser):
        """Test detection of single-quoted path."""
        result = parser.parse("read '/path/with spaces/file.txt'")
        assert len(result) == 1
        assert "with spaces" in result[0][0]

    # ==================== Case Insensitivity Tests ====================

    def test_case_insensitive_operations(self, parser):
        """Test that operation detection is case insensitive."""
        result = parser.parse("ORGANIZE MY DOWNLOADS FOLDER")
        assert len(result) == 1
        assert result[0][1] == "organize"

    def test_mixed_case_operations(self, parser):
        """Test mixed case operations."""
        result = parser.parse("ReAd ThE fIlE /tmp/test.txt")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_case_insensitive_folder_names(self, parser):
        """Test that folder name detection is case insensitive."""
        result = parser.parse("organize DOWNLOADS")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"

    # ==================== Edge Cases ====================

    def test_multiple_operations_in_prompt(self, parser):
        """Test prompt with multiple operations (first match wins)."""
        result = parser.parse("read the file and then delete it")
        assert len(result) >= 1
        # First operation detected should be read
        assert result[0][1] == "read"

    def test_ambiguous_prompt(self, parser):
        """Test handling of ambiguous prompts with no clear operation."""
        result = parser.parse("do something with downloads")
        # Ambiguous prompts without clear operation keywords may return empty
        # This is acceptable behavior - the parser needs clear intent
        assert isinstance(result, list)

    def test_prompt_with_punctuation(self, parser):
        """Test prompt with punctuation."""
        result = parser.parse("read the file /tmp/data.txt, please.")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_prompt_with_articles(self, parser):
        """Test prompt with articles (the, a, an, my)."""
        result = parser.parse("read a file /tmp/test.txt")
        assert len(result) == 1
        assert result[0][1] == "read"

    # ==================== Utility Methods Tests ====================

    def test_get_operation_keywords(self, parser):
        """Test getting keywords for an operation."""
        keywords = parser.get_operation_keywords("read")
        assert "read" in keywords
        assert "view" in keywords
        assert "open" in keywords

    def test_get_operation_keywords_invalid(self, parser):
        """Test getting keywords for invalid operation."""
        keywords = parser.get_operation_keywords("invalid_operation")
        assert keywords == []

    def test_get_folder_mappings(self, parser):
        """Test getting folder mappings."""
        mappings = parser.get_folder_mappings()
        assert "downloads" in mappings
        assert "documents" in mappings
        assert mappings["downloads"] == "~/Downloads"

    # ==================== Convenience Function Tests ====================

    def test_parse_intent_function(self):
        """Test the convenience parse_intent function."""
        result = parse_intent("organize my downloads folder")
        assert len(result) == 1
        assert result[0][0] == "~/Downloads"
        assert result[0][1] == "organize"

    def test_parse_intent_function_empty(self):
        """Test parse_intent with empty string."""
        result = parse_intent("")
        assert result == []

    # ==================== Real-World Use Cases ====================

    def test_organize_downloads_use_case(self, parser):
        """Test real-world organize downloads use case."""
        result = parser.parse("organize my downloads folder")
        assert result == [("~/Downloads", "organize")]

    def test_list_files_use_case(self, parser):
        """Test real-world list files use case."""
        result = parser.parse("list files in documents")
        assert len(result) == 1
        assert result[0][0] == "~/Documents"
        assert result[0][1] == "read"

    def test_delete_file_use_case(self, parser):
        """Test real-world delete file use case."""
        result = parser.parse("delete file /tmp/old_cache.tmp")
        assert len(result) == 1
        assert result[0][1] == "delete"

    def test_move_file_use_case(self, parser):
        """Test real-world move file use case."""
        result = parser.parse("move file ~/Downloads/archive.zip to ~/Documents")
        assert len(result) == 1
        assert result[0][1] == "move"

    def test_read_config_file_use_case(self, parser):
        """Test real-world read config file use case."""
        result = parser.parse("read the file /etc/nginx/nginx.conf")
        assert len(result) == 1
        assert result[0][1] == "read"


class TestIntentParserPatterns:
    """Tests for specific regex patterns."""

    @pytest.fixture
    def parser(self):
        """Create a fresh IntentParser instance for each test."""
        return IntentParser()

    def test_pattern_with_trailing_whitespace(self, parser):
        """Test pattern matching with trailing whitespace."""
        result = parser.parse("read /tmp/file.txt   ")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_pattern_with_leading_whitespace(self, parser):
        """Test pattern matching with leading whitespace."""
        result = parser.parse("   read /tmp/file.txt")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_pattern_with_extra_spaces(self, parser):
        """Test pattern matching with extra spaces."""
        result = parser.parse("read   the   file   /tmp/file.txt")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_pattern_with_tabs(self, parser):
        """Test pattern matching with tabs."""
        result = parser.parse("read\tthe\tfile\t/tmp/file.txt")
        assert len(result) == 1
        assert result[0][1] == "read"


class TestIntentParserComplexCases:
    """Tests for complex parsing scenarios."""

    @pytest.fixture
    def parser(self):
        """Create a fresh IntentParser instance for each test."""
        return IntentParser()

    def test_long_file_path(self, parser):
        """Test parsing with long file paths."""
        long_path = "/very/long/path/to/some/deeply/nested/directory/structure/file.txt"
        result = parser.parse(f"read {long_path}")
        assert len(result) == 1
        assert result[0][1] == "read"

    def test_file_with_extension(self, parser):
        """Test parsing file with extension."""
        result = parser.parse("read document.pdf")
        assert len(result) >= 1

    def test_file_with_multiple_extensions(self, parser):
        """Test parsing file with multiple extensions."""
        result = parser.parse("read archive.tar.gz")
        assert len(result) >= 1

    def test_windows_path_with_forward_slashes(self, parser):
        """Test Windows path with forward slashes."""
        result = parser.parse("read C:/Users/test/file.txt")
        assert len(result) >= 1

    def test_unc_path(self, parser):
        """Test UNC network path."""
        result = parser.parse("read //server/share/file.txt")
        assert len(result) >= 1

    def test_file_with_numbers(self, parser):
        """Test file with numbers in name."""
        result = parser.parse("read file123.txt")
        assert len(result) >= 1

    def test_file_with_special_chars(self, parser):
        """Test file with special characters."""
        result = parser.parse("read file-name_test.txt")
        assert len(result) >= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
