# Every README number comes from results/*.json, built from raw files in results/raw/.
PY ?= python3

.PHONY: results check-results test reproduce

results:            ## rebuild results/*.json from raw files, then render README blocks
	$(PY) scripts/build_results.py
	$(PY) scripts/render_readme.py

check-results:      ## CI: fail if results/*.json or README blocks don't match their sources
	$(PY) scripts/build_results.py --check
	$(PY) scripts/render_readme.py --check

test:
	$(PY) -m pytest -q

reproduce:          ## one command: rebuild every results/*.json from raw data and re-render README numbers, then check
	$(PY) scripts/build_results.py
	$(PY) scripts/render_readme.py
	$(PY) scripts/build_results.py --check
	$(PY) scripts/render_readme.py --check
