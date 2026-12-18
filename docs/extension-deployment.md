# 신고 버튼 확장 사내 배포 가이드

**한국어** | [English](extension-deployment.en.md)

LinkedIn 신고 버튼 확장(`extension/`)을 회사 PC에 배포하고, 직원이 **회사 계정(SSO)으로 로그인**해 신고하게 만드는 순서입니다. 서버 코드는 바꾸지 않고, 서버에 이미 있는 OIDC 설정을 씁니다.

## 0. 준비물
- persona-guard 서버가 직원 PC에서 접속되는 **https 주소** (예: `https://persona-guard.corp.example`)
- 회사 IdP(Keycloak, AD FS 등)에서 클라이언트를 만들 수 있는 권한
- Chrome Web Store(또는 Edge Add-ons) 개발자 계정, 그리고 Chrome/Edge를 정책으로 관리하는 도구(GPO, MDM 등)

## 1. 확장 패키징과 게시
```bash
bash scripts/pack-extension.sh      # dist/persona-guard-extension-<버전>.zip
```
1. 이 zip을 Chrome Web Store 개발자 대시보드에 올립니다. 공개 범위는 **비공개(Private, 조직 한정) 또는 미등록(Unlisted)** 으로 합니다. Edge는 Edge Add-ons에 같은 방식으로 올립니다.
2. 게시되면 **확장 ID**(32자 영문)가 정해집니다. 이후 단계에서 `<확장ID>`로 씁니다.
3. 버전을 올릴 때는 `extension/manifest.json`의 `version`을 올리고 다시 패키징해 올립니다. 정책으로 강제 설치된 PC는 자동으로 갱신됩니다.

## 2. IdP에 클라이언트 등록
확장은 **공개 클라이언트(비밀키 없음)의 인가 코드 + PKCE** 흐름으로 로그인하고, 받은 **ID 토큰**을 서버에 보냅니다.

| 항목 | 값 |
|---|---|
| 클라이언트 유형 | Public (client secret 없음), Standard flow(인가 코드) 사용, PKCE S256 필수 |
| 클라이언트 ID | 예: `persona-guard` (아래 서버의 `OIDC_AUDIENCE`와 같아야 함) |
| Redirect URI | `https://<확장ID>.chromiumapp.org/` (끝의 `/` 포함, 정확히 일치) |
| 토큰 | ID 토큰의 `aud`에 클라이언트 ID, `iss`에 issuer 주소가 들어가야 함 |
| 역할(그룹) | 서버가 읽는 클레임(`OIDC_ROLE_CLAIM`, 기본 `roles`)이 **ID 토큰에** 들어가도록 매퍼/scope 설정 |

ID 토큰에 역할 클레임이 없어도 로그인은 되고 `MEMBER`(신고만 가능)로 처리됩니다. 신고만 하는 이 확장에는 충분합니다.

## 3. 서버 설정 (이미 있는 변수)
```bash
export OIDC_ISSUER=https://idp.corp.example/realms/corp     # IdP의 issuer, https 필수
export OIDC_AUDIENCE=persona-guard                          # 위 클라이언트 ID
# export OIDC_ROLE_CLAIM=realm_access.roles                 # 필요할 때만
# SSO로 전환이 끝나면 JWT_SECRET은 비웁니다 (README "인증 및 사내 SSO 연동" 참고)
```
서버 쪽 CORS 설정은 필요 없습니다(확장이 권한을 받아 직접 접속).

## 4. 정책으로 강제 설치와 사전 설정 배포
직원이 서버 주소나 IdP를 직접 입력하지 않도록 **관리 정책으로 한 번에 배포**합니다. 아래 JSON은 Linux(`/etc/opt/chrome/policies/managed/persona-guard.json`)의 예이고, Windows는 같은 이름·값을 GPO/레지스트리로, macOS는 구성 프로필로 넣습니다.

```json
{
  "ExtensionSettings": {
    "<확장ID>": {
      "installation_mode": "force_installed",
      "update_url": "https://clients2.google.com/service/update2/crx",
      "toolbar_pin": "force_pinned"
    }
  },
  "3rdparty": {
    "extensions": {
      "<확장ID>": {
        "serverUrl": "https://persona-guard.corp.example",
        "oidcIssuer": "https://idp.corp.example/realms/corp",
        "oidcClientId": "persona-guard",
        "oidcScope": "openid roles"
      }
    }
  }
}
```
- Edge는 `update_url`이 `https://edge.microsoft.com/extensionwebstorebase/v1/crx`이고, 정책 경로가 `Microsoft Edge`입니다.
- Windows 레지스트리에서는 `HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<확장ID>\policy` 아래에 `serverUrl` 등을 문자열(REG_SZ)로, `allowManualToken`은 DWORD(1/0)로 넣습니다.
- 사전 설정 항목: `serverUrl`(지정하면 사용자가 바꿀 수 없음), `oidcIssuer`+`oidcClientId`(둘 다 있어야 "SSO로 로그인" 버튼이 나타남), `oidcScope`(기본 `openid`), `allowManualToken`(SSO가 있을 때 토큰 입력란을 보일지, 기본 숨김), `language`(`ko` 또는 `en`: 사용자가 팝업 위쪽 버튼으로 고르기 전의 기본 언어, 비우면 브라우저 언어를 따름).

## 5. 직원이 보는 흐름
1. 도구 모음에 **persona-guard 신고** 아이콘이 고정되어 있습니다.
2. LinkedIn에서 신고할 대화를 드래그해 선택하고 아이콘을 누릅니다.
3. 처음 한 번 **회사 계정(SSO)으로 로그인**을 누르면 회사 로그인 창이 열리고, 브라우저가 "persona-guard 서버와 로그인 서버에 접속해도 되는지" 한 번 묻습니다. (선택 호스트 권한은 정책으로 미리 허용할 수 없어 사용자에게 한 번 묻습니다.)
4. 양식을 확인하고 **신고하기**를 누르면 접수되고, 자동 평가 결과가 바로 표시됩니다.
로그인 정보는 브라우저 메모리에만 있고 브라우저를 닫으면 사라집니다. ID 토큰이 만료되면 IdP 세션이 살아 있는 동안 조용히 갱신하고, 아니면 다시 로그인하라고 안내합니다.

## 6. 배포 후 확인 체크리스트
- [ ] 한 명의 시험 PC에서 정책 적용 후 `chrome://policy`에 `ExtensionSettings`와 확장의 정책 값이 보인다
- [ ] 아이콘 클릭 → "SSO로 로그인" 버튼만 보이고 서버 주소 칸이 잠겨 있다
- [ ] 로그인 후 시험 신고가 접수되고 분석가 화면(`/analyst`)에 나타난다
- [ ] 서버 감사 로그/`users`에 SSO 사용자가 생성된다(`AUTO_PROVISION_USERS=true`)
- [ ] 로그인 창이 "redirect_uri 불일치" 오류를 내면 2단계의 Redirect URI에 `https://<확장ID>.chromiumapp.org/`가 정확히 등록됐는지 확인한다

## 알려진 제약
- 확장 ID는 스토어에 올린 뒤에야 정해지므로, IdP 등록(2단계)과 정책(4단계)은 게시 후에 합니다.
- LinkedIn 화면 구조가 바뀌면 이름·소개 자동 채움이 비어 있을 수 있습니다(프로필 주소와 계정은 URL에서 가져옵니다).
- 여기서는 Chrome/Edge(Manifest V3)만 다룹니다.
