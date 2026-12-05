.PHONY: setup build-frontend run test benchmark demo clean

PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; elif [ -x .venv/Scripts/python.exe ]; then echo .venv/Scripts/python.exe; else echo python3; fi)

setup:
	python3 -m venv .venv || python -m venv .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt
	cd frontend && npm install --no-audit --no-fund

build-frontend:
	cd frontend && npm install --no-audit --no-fund && npm run build

run: build-frontend
	$(PYTHON) -m src.demo
	$(PYTHON) -m src.main

test:
	$(PYTHON) -m pytest -v

benchmark:
	$(PYTHON) -m src.benchmarks.run_benchmark --calls 100000 --batch-size 2000 --workers 4 --output reports/benchmark_results.json

demo:
	$(PYTHON) -m src.demo

clean:
	$(PYTHON) -c "import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in [pathlib.Path('.pytest_cache'), pathlib.Path('frontend/dist'), *pathlib.Path('.').rglob('__pycache__')]]; [p.unlink(missing_ok=True) for p in pathlib.Path('data/runtime').glob('*.db*')]"
