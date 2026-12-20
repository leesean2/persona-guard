# persona-guard 확장 개인정보 안내 / Extension privacy notice

시행일: ____ (웹 스토어에 올리는 날짜로 채우세요) · 문의: https://github.com/leesean2/persona-guard/issues

## 한국어

**빠른 확인(서버 없이 쓰는 기본 기능)**
- 붙여 넣은 메시지와 프로필 내용은 이 기기 안에서만 평가합니다. 개발자나 다른 곳으로 보내지 않습니다.
- "도메인 등록일 확인" 버튼을 누를 때만, 메시지에 나온 **도메인 이름**을 IANA(`data.iana.org`)와 해당 도메인 등록 기관의 RDAP 서버로 보내 등록일을 묻습니다. 메시지 내용은 보내지 않습니다.

**이 기기에 저장하는 것**
- 언어 설정, 직접 입력한 위협 지표 목록, 연결한 서버 주소, 화면 읽기 동의 여부.
- 로그인 정보와 작성 중인 신고는 브라우저를 닫으면 지워지는 세션 저장소에만 둡니다.

**회사 서버에 연결한 경우(선택)**
- 신고하기를 누르면 작성한 신고를 사용자 또는 소속 조직이 지정한 persona-guard 서버로 보냅니다. 그 서버는 조직이 운영하며, 그 처리는 조직의 개인정보 처리방침을 따릅니다. 개발자는 그 데이터를 받지 않습니다.
- 회사 계정(SSO) 로그인은 조직의 로그인 서버와 직접 이루어지며, 확장은 비밀번호를 보지 않습니다.
- 화면 읽기는 기본으로 꺼져 있고, 켠 뒤에도 아이콘을 눌렀을 때 현재 페이지 주소와 직접 선택한 글만 읽습니다.

**하지 않는 것**
- 분석·광고·추적 도구를 쓰지 않습니다. 데이터를 판매하거나 확장의 목적과 무관하게 쓰지 않습니다. 개발자가 운영하는 서버는 없습니다.

## English

**Quick check (the default; no server needed)**
- Messages and profile details you paste are scored on this device only. They are not sent to the developer or anyone else.
- Only when you press "Look up domain registration date", the **domain names** found in the messages are sent to IANA (`data.iana.org`) and the domains' registry RDAP servers. Message text is not sent.

**Stored on this device**
- Your language, your own threat-indicator list, the server address you connected and whether you turned on screen reading.
- Sign-in and an unfinished report are kept in session storage, cleared when the browser closes.

**If you connect a company server (optional)**
- "Report" sends your report to the persona-guard server you or your organization set. Your organization runs that server, and its privacy policy applies. The developer does not receive that data.
- Company sign-in (SSO) happens directly with your organization's identity provider; the extension never sees your password.
- Screen reading is off by default; once turned on, it reads only the page address and the text you selected, when you click the icon.

**What it does not do**
- No analytics, advertising or tracking. No data is sold or used for anything unrelated to this purpose. The developer runs no server.
