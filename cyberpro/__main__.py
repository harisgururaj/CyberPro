"""Launch CyberPro with python -m cyberpro."""

import sys


def main():
    try:
        from .ui import MainWindow, create_application
    except (ImportError, OSError):
        print(
            "CyberPro needs PySide6 and PyMuPDF. Install the desktop dependencies with "
            "python -m pip install -r requirements.txt. See README.md for setup.",
            file=sys.stderr,
        )
        return 1
    app = create_application()
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
