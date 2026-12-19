# Screen Mirror
로컬: pip install -r requirements.txt && python app.py
Railway: GitHub 연결 → New Project → Deploy from GitHub → + New → Database → PostgreSQL
 → 앱 서비스 Variables에 DATABASE_URL=${{Postgres.DATABASE_URL}}, SECRET_KEY=(긴 랜덤 문자열) 추가 → Settings > Networking > Generate Domain

## 원격 조작 (PC)
1. 조작당할 PC: `cd agent && pip install -r requirements.txt && python agent.py --site https://내주소.up.railway.app`
2. 웹의 "내 화면 공유" 화면에서 나온 토큰 입력 → 에이전트 연결 → 원격 조작 허용 체크
3. 반드시 "전체 화면"을 공유해야 마우스 위치가 맞습니다. (주 모니터 기준)
