import subprocess
import sys
import threading
import webbrowser

HOST = "127.0.0.1"
PORT = 8000


def main() -> None:
    print("Running Ruff linter...")
    subprocess.run([sys.executable, "-m", "ruff", "check", "."], check=True)

    print("Running pytest + Hypothesis suite...")
    subprocess.run([sys.executable, "-m", "pytest", "-q"], check=True)

    url = f"http://{HOST}:{PORT}"
    print(f"Starting LeakGuard at {url} (API docs at {url}/docs)")
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    subprocess.run(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "src.app:app",
            "--host",
            HOST,
            "--port",
            str(PORT),
            "--reload",
        ],
        check=True,
    )


if __name__ == "__main__":
    main()
