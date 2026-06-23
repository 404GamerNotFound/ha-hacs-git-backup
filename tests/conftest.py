"""Test setup without importing the Home Assistant integration entry point."""

import sys
from pathlib import Path
from types import ModuleType

PACKAGE_PATH = Path(__file__).parents[1] / "custom_components" / "git_backup"

package = ModuleType("custom_components.git_backup")
package.__path__ = [str(PACKAGE_PATH)]
sys.modules["custom_components.git_backup"] = package
