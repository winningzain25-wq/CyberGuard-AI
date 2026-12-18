
"""Console-free Windows entry point. The shortcut invokes this with pythonw."""
import sys

from backend.app import windows_desktop

if __name__ == "__main__":
    sys.exit(windows_desktop.main(sys.argv[1:]))
