# Detection Data Contract Monitor

**Standalone Windows, macOS, and Linux setup:** Python 3.11+. The server opens the app in your browser and runs on this computer only. Run `py -3 server.py` on Windows or `python3 server.py` on macOS/Linux. If the browser does not open, visit the localhost URL printed in the terminal. This repo includes the shared local UI, API, and opt-in history, so the combined workbench is not required.

Default address: http://127.0.0.1:8786/. Run `python verify.py` for this app and HTTP tests. This is an AI-assisted portfolio project; the linked Devpost award belongs to the original team. [Maintainer portfolio](https://github.com/KALAISELVISENTHILKUMAR).

Paste/upload a JSON bundle with per-source contracts and measurements:

```json
{"records":[{"source":"edge","port":"443","action":"deny"}],"baseline":[{"source":"edge","port":443,"action":"deny"}],"contracts":{"edge":{"port":{"type":"integer"},"action":{"type":"string","enum":["allow","deny"]}}}}
```

Optional `{"drift_percentage_points":15}` sets the threshold (inclusive). Use `*` as a fallback contract. Required defaults true. Null and missing values count separately; type-invalid values count as present but invalid. Boolean values never count as integers. Baseline and current both use the supplied contract, and the results show drift in percentage points. Unrecognized sources are reported, never accepted under a nonexistent contract. Unexpected fields are reported separately (first 100 distinct extras per source). This reports schema readiness, not intrusion detection or coverage validation.

## Test and integrate

From this folder, run `python -m unittest discover -v` (standard-library Python 3.11+). `lab.py` exports `INFO` and `run(payload)`, with payload keys `text`, `files` (single UTF-8 file as validated Base64), and `options`. Maximum uploaded/pasted input is 4 MiB; parsers cap at 10,000 records per array or file. The plug-in does not write files or contact a network.

Inspired by [Luminary (Challenge 3)](https://devpost.com/software/luminary-ydkwsi); no original source code or assets copied.
