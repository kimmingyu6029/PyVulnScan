# PyVulnScan

Python CLI 기반 단일 페이지 웹 취약점 점검 도구입니다. URL 쿼리와 HTML 폼을 수집하고 보안 헤더, TLS 인증서, 쿠키 플래그, security.txt/robots.txt, 반사형 XSS 후보, 에러 기반 SQL Injection 후보를 점검합니다. 로컬 취약·방어 서버와 Docker DVWA에서 실제 검증했습니다.

## 빠른 시작 (Windows PowerShell)

Python 3.11 이상이 필요합니다. 현재 작업 폴더에는 의존성을 설치한 `.venv`가 준비되어 있습니다.

```powershell
# 새 환경에서 설치할 때
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 터미널 1: 127.0.0.1에만 바인딩되는 의도적 취약 실습 서버
.\.venv\Scripts\python.exe -m demo.server --port 8765

# 터미널 2: 취약 페이지의 GET·POST 점검
.\.venv\Scripts\python.exe main.py -u "http://127.0.0.1:8765/vulnerable?q=hello&id=1" --scan all --include-post -o reports/local.json --html reports/local.html

# 방어 페이지와 비교
.\.venv\Scripts\python.exe main.py -u "http://127.0.0.1:8765/safe?q=hello&id=1" --scan all --include-post -o reports/local-safe.json

# 자동 검증
.\.venv\Scripts\python.exe -m pytest -q
```

이번 검증에 사용한 정확한 의존성 버전은 `requirements-lock.txt`에 기록되어 있습니다. 같은 버전으로 준비하려면 `pip install -r requirements-lock.txt`를 사용하십시오.

`python -m pyvulnscan`으로도 실행할 수 있습니다. `pip install .` 설치 시 `pyvulnscan` 명령이 제공되고, 페이로드 파일도 패키지에 포함됩니다. 현재 PC는 생성된 `.exe` 런처를 Windows 애플리케이션 제어 정책으로 차단하므로 위의 `python main.py` 또는 `python -m pyvulnscan` 방식으로 실행하십시오. 설치된 패키지의 모듈 실행과 페이로드 포함 여부는 별도 확인했습니다.

## 주요 옵션

| 옵션 | 동작 / 기본값 |
| --- | --- |
| `-u`, `--url` | 권한을 가진 HTTP(S) 대상 URL, 필수 |
| `--scan all` | 전체 점검. `headers`, `tls`, `cookies`, `exposure`, `xss`, `sqli`를 공백으로 조합 가능 |
| `--include-post` | POST 폼 점검 활성화. 기본은 GET만 제출 |
| `--delay` | 요청 시작 간 최소 간격, 기본 0.2초 |
| `--timeout` | 연결·읽기 타임아웃과 응답 읽기 기한 검사, 기본 5초 |
| `--max-requests` | 리다이렉트·기준 응답을 포함한 최대 요청 수, 기본 200 |
| `--max-points` | 검사할 파라미터 위치 수, 기본 30 |
| `--max-body-bytes` | 압축 해제 후 응답 본문 상한, 기본 2,000,000바이트 |
| `--header "NAME: VALUE"` | 반복 가능. Cookie·Authorization 등 세션 헤더 설정 |
| `-o`, `--output` | JSON 저장 경로, 기본 `report.json` |
| `--html` | 선택적 HTML 보고서 저장 경로 |
| `--console-html` | 실제 Rich 터미널 출력의 HTML 기록 저장 |
| `--fail-on High` | 지정 위험도 이상 결과가 있으면 종료 코드 3 |

인증 쿠키 예시:

```powershell
.\.venv\Scripts\python.exe main.py -u "http://127.0.0.1:8765/safe?q=hello" --scan headers --header "Cookie: session=YOUR_SESSION"
```

종료 코드는 **0** 정상 완료, **1** 네트워크·출력 실패 또는 부분 완료, **2** 인자 오류, **3** `--fail-on` 기준 충족, **130** 사용자 중단입니다. 탐지 결과가 있어도 `--fail-on`을 사용하지 않으면 정상 완료는 0입니다.

## 점검 방식

- **헤더:** CSP 누락, HTTPS에서 HSTS 누락, 프레임 방어 미설정, `nosniff` 누락, `Server`/`X-Powered-By`의 구체적 버전을 확인합니다. 유효한 CSP `frame-ancestors`가 있으면 X-Frame-Options 누락을 별도 보고하지 않습니다. 정책의 전체 보안 강도를 평가하지는 않습니다.
- **TLS:** 대상 출처에 검증된 TLS 핸드셰이크를 1회 수행해 인증서 검증 실패, 만료·만료 임박(30일/14일), 구버전 프로토콜(TLS 1.1 이하)을 확인합니다. HTTP 대상은 평문 전송으로 보고하며, 범위 밖인 443 포트를 따로 탐색하지 않습니다.
- **쿠키:** 첫 응답의 `Set-Cookie`에서 Secure, HttpOnly, SameSite 누락과 `SameSite=None`인데 Secure가 없는 경우를 확인합니다. 로그인 후에만 생기는 쿠키는 별도 확인이 필요합니다.
- **노출 파일:** 같은 출처의 `/.well-known/security.txt`(RFC 9116 Contact 필드)와 `/robots.txt`(민감해 보이는 Disallow 경로)를 요청 예산 안에서 확인합니다.
- **점수:** 보고서에 위험도별 차감(High 15, Medium 8, Low 4)으로 계산한 0~100 휴리스틱 점수(`score`)가 포함됩니다. 보안 등급이 아니라 결과 요약용 지표입니다.
- **XSS:** 고유 마커를 포함한 페이로드 원문이 HTML 응답에 반사되는지 확인합니다. 실행 컨텍스트와 브라우저 실행은 검증하지 않아 `Potential Reflected XSS`, Medium으로 보고합니다.
- **SQLi:** 원래 값의 기준 응답과 주입 응답을 비교합니다. 기준 응답에 없었던 MySQL·PostgreSQL·MSSQL·Oracle·SQLite 오류 시그니처가 나타나면 `Potential Error-based SQL Injection`, High로 보고합니다. DB 접근 성공이나 실제 악용 가능성을 증명하는 결과는 아닙니다.
- **폼:** input·textarea·select, 중복 이름, 선택 값, 체크된 checkbox/radio를 처리합니다. hidden 값과 첫 번째 이름 있는 submit 버튼 값은 유지하되 주입하지 않습니다. password·file·disabled 필드와 지원하지 않는 폼 인코딩은 제외합니다. URL과 폼에서 같은 취약점 후보를 찾으면 결과를 중복 제거합니다.
- **범위:** 최초 URL과 같은 scheme/host/port만 허용합니다. 외부 action 및 리다이렉트를 차단하고, 내부 리다이렉트는 5회까지 따릅니다. HTTP→HTTPS 전환도 출처가 달라 차단되므로 최종 HTTPS URL을 직접 입력하십시오.

## 결과와 사진

| 경로 | 내용 |
| --- | --- |
| `reports/vulnerable.json`, `.html` | 로컬 취약 페이지 실제 점검 결과 |
| `reports/safe.json`, `.html` | 방어 페이지 실제 점검 결과 |
| `reports/tests.txt`, `tests.xml` | 실제 pytest 출력 및 JUnit 결과 |
| `reports/validation.json` | 실행 환경, UTC 시각, 대상, 요청 수, 요약 |
| `reports/dvwa-xss.*`, `dvwa-sqli.*` | 실제 Docker DVWA low 단계의 탐지 결과 |
| `reports/dvwa-validation.json` | DVWA 이미지 ID, 점검 범위 및 결과 |
| `사진/` | 보고서용 실제 브라우저 PNG 캡처와 사진 설명 |
| `docs/프로젝트_완료보고서.md` | 구현 범위, 검증 결과, 한계, 그림 삽입 예시 |
| `output/playwright/` | 캡처 원본 및 코드·실행 로그를 렌더링한 HTML |

재현용 자료 생성:

```powershell
.\.venv\Scripts\python.exe tools/build_evidence.py
# 선택: PNG도 다시 생성 (Node.js/npm, Playwright Chromium 필요)
powershell -ExecutionPolicy Bypass -File tools/capture_evidence.ps1
```

Docker DVWA 재검증 (이 프로젝트의 전용 로컬 컨테이너만 생성·초기화):

```powershell
docker compose -p pyvulnscan-validation-df06 -f demo/compose.dvwa.yml up -d
.\.venv\Scripts\python.exe tools/validate_dvwa.py
# 검증용 컨테이너와 해당 실습 데이터 정리
docker compose -p pyvulnscan-validation-df06 -f demo/compose.dvwa.yml down -v
```

DVWA는 [공식 Compose](https://github.com/digininja/DVWA/blob/master/compose.yml)의 이미지와 DB 구성을 기반으로 하며 `127.0.0.1:4289`에서만 접근할 수 있습니다. 편의를 위해 인증을 비활성화한 low 보안 단계의 의도적 취약 실습 환경입니다. 검증 스크립트는 프로젝트 이름과 로컬 포트 바인딩을 검사한 후 **해당 전용 DVWA DB를 초기화**합니다. 실행 후 반드시 실습 컨테이너를 정리하십시오.

## 프로젝트 구조

```text
main.py                   CLI 진입점
pyvulnscan/
  cli.py                  인자 검증·종료 코드
  runner.py               스캔 파이프라인
  models.py               결과 모델·위험도 집계
  core/requester.py       세션·요청 제한·출처 제한
  core/crawler.py         URL·폼 수집
  scanners/               헤더·TLS·쿠키·노출 파일·XSS·SQLi 점검
  payloads/               XSS·SQLi 텍스트 벡터
  reporter/output.py      터미널·JSON·HTML
demo/server.py            SQLite 기반 로컬 취약·방어 서버
tests/                    단위·로컬 HTTP·CLI 통합 테스트
tools/                    결과 및 사진 재현 도구
```

## 사용 범위와 한계

본인 소유 또는 명시적으로 허가받은 대상에만 사용하십시오. 폼 제출과 페이로드 주입은 서버 동작 및 데이터에 영향을 줄 수 있으므로 실습·검증 환경에서 실행하십시오. `demo.server`는 의도적으로 취약하며 로컬 실행용입니다.

크롤러는 첫 응답의 URL 쿼리와 폼만 점검하며 링크를 재귀 탐색하거나 JavaScript를 실행하지 않습니다. 로그인 자동화, CSRF 토큰 갱신, 저장형·블라인드 XSS, 블라인드 SQLi, 우회·지연 기반 기법은 포함하지 않습니다. 숨겨진 취약점이 없다는 보증으로 사용하지 마십시오. TLS 인증서 검증은 유지합니다.

JSON과 HTML에 URL·주입 값·증거가 저장되므로 쿼리 및 hidden 필드에 민감정보가 있는 환경의 보고서는 공유 전에 확인하십시오. HTML 보고서는 증거를 이스케이프하고 스크립트를 차단합니다. 요청 취소 시 부분 리포트 저장은 지원하지 않습니다.

현재 실제 검증 환경은 Windows 11 / Python 3.14.3이며, 자동 테스트 45개와 Docker DVWA low 단계의 XSS·SQLi 탐지를 확인했습니다. Python 3.11·3.14용 GitHub Actions 설정도 포함되어 있습니다. 원격 CI 및 Juice Shop 검증은 실행하지 않았습니다.
