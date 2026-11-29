# 보고서용 사진 자료

2026년 11월 30일 KST에 실제 소스·로컬 스캔 결과·pytest 출력을 Chromium 브라우저로 렌더링하여 PNG로 캡처했습니다. 외부 사이트는 점검하지 않았습니다.

| 파일 | 권장 캡션 |
| --- | --- |
| `01-vulnerable-report.png` | 로컬 취약 페이지의 GET·POST 스캔 결과: High 2, Medium 3, Low 2, Info 1 |
| `02-safe-report.png` | 방어 조치를 적용한 페이지의 비교 결과: 탐지 0건 |
| `03-cli-result.png` | 실제 Rich CLI 실행 출력의 HTML 기록을 브라우저로 렌더링한 화면 |
| `04-architecture.png` | 구현된 CLI·요청·수집·탐지·보고 모듈과 데이터 흐름 |
| `05-xss-code.png` | 고유 마커와 원문 반사 여부를 확인하는 실제 XSS 탐지 코드 |
| `06-sqli-code.png` | DBMS 오류 시그니처와 기준 응답 비교를 수행하는 실제 SQLi 탐지 코드 |
| `07-crawler-code.png` | 동일 출처 폼·쿼리 수집 및 입력 필드 처리 코드 |
| `08-requester-code.png` | 요청 지연·예산·타임아웃·응답 크기·리다이렉트 제한 코드 |
| `09-tests.png` | 실제 pytest 실행 결과: 38 passed |
| `10-json-report.png` | 실제 취약 페이지 스캔 결과의 구조화된 JSON 전체 |
| `11-dvwa-xss.png` | 실제 로컬 Docker DVWA low 단계의 반사형 XSS 후보 탐지 |
| `12-dvwa-sqli.png` | 실제 로컬 Docker DVWA low 단계의 SQLi 후보 탐지 |

코드 사진은 소스 파일을 HTML로 렌더링한 캡처이며, CLI 사진은 실제 터미널 창의 스크린샷이 아닌 Rich 콘솔 기록입니다. 실제 데이터는 `reports/`에서 확인할 수 있습니다. 브라우저 렌더링용 HTML과 PNG 원본은 `output/playwright/`에 보관했습니다.

재생성: 프로젝트 루트에서 `.\.venv\Scripts\python.exe tools/build_evidence.py` 실행 후 `powershell -ExecutionPolicy Bypass -File tools/capture_evidence.ps1`을 실행합니다. Node.js/npm과 Playwright Chromium이 필요합니다.
