"""Application entry point."""

import sys

from PySide6.QtWidgets import QApplication

from .ui.main_window import MainWindow


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    selftest = "--selftest" in argv
    argv = [a for a in argv if a != "--selftest"]

    app = QApplication.instance() or QApplication(argv)
    app.setStyle("Fusion")
    win = MainWindow()

    if selftest:
        first_proc = ""
        if win.process_box.count() > 0:
            first_proc = win.process_box.itemText(0)
        print(
            "SELFTEST OK launchers={0} instances={1} processes={2} path='{3}' proc='{4}'".format(
                win.launcher_box.count(),
                win.instance_box.count(),
                win.process_box.count(),
                win.path_box.text(),
                first_proc,
            )
        )
        win.close()
        return 0

    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
