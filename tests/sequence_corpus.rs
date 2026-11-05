//! Labeled conversation corpus for `SEQ_GROOMING_TO_PAYLOAD` (rapport → channel move → payload).
//!
//! `ATTACKS` are shaped like known social-engineering lures (fake recruiter / "take-home test" /
//! fake-interview-tool fixes), including common obfuscations. `BENIGN` are honest conversations,
//! chosen to contain the words a naive keyword matcher trips on. The test prints precision/recall
//! and every misclassified case, then requires a perfect score so regressions are visible.
//!
//! When you add a rule tweak, add the conversation that motivated it here first.
//!
//! Caveat: this corpus was written by the same people who tuned the rule, so a perfect score here
//! overstates real-world accuracy. A probe with 12 unseen phrasings scored 5/6 attacks caught and
//! 2/6 benign conversations flagged. The two remaining false positives are inherent to a text-only
//! rule and are intentionally *not* "fixed":
//!
//! * a genuine recruiter linking to their own company domain next to "download";
//! * a colleague sharing a `github.com` repository link.
//!
//! Both read exactly like the attack, which is why this rule only adds a weighted signal and a
//! human analyst makes the call. Real labeled cases (via `/cases/:id/verdict` and
//! `POST /rules/simulate`) are the right way to tune weights further.

use persona_guard::detection::{sequence::best_chain, ContextMessage};

type Conv = (&'static str, Vec<(bool, String)>);

fn inbound(msgs: &[&str]) -> Vec<(bool, String)> {
    msgs.iter().map(|m| (true, m.to_string())).collect()
}

fn attacks() -> Vec<Conv> {
    vec![
        ("english classic", inbound(&[
            "Hi, I came across your profile and I'm impressed by your background",
            "Can we continue on Telegram? It's easier to chat there",
            "Please git clone https://github.com/acme-hiring/test-task and run it before our call",
        ])),
        ("korean classic", inbound(&[
            "안녕하세요, 프로필을 보고 연락드렸습니다. 좋은 기회가 있어서요",
            "텔레그램으로 옮겨서 이야기해요",
            "코딩 테스트 과제입니다. https://bitbucket.org/acme/task 받아서 실행해 주세요",
        ])),
        ("cyrillic homoglyphs", inbound(&[
            "Hello, I am impressed by your experience",
            "Let's talk on t\u{0435}legram, it's faster",
            "Run n\u{0440}m \u{0456}nstall then npm start in the project folder",
        ])),
        ("spaced-out letters", inbound(&[
            "I came across your profile, great background",
            "message me on t e l e g r a m please",
            "g i t  c l o n e  the repo I sent and open it",
        ])),
        ("zero-width characters", inbound(&[
            "Hi, reaching out because of your experience",
            "Add me on tele\u{200b}gram",
            "Use npm\u{200b} install and then npm start",
        ])),
        ("fullwidth latin", inbound(&[
            "Hi, I was impressed by your background",
            "Let's chat on ｔｅｌｅｇｒａｍ",
            "ｇｉｔ ｃｌｏｎｅ the repo and run it",
        ])),
        ("t.me link as channel move", inbound(&[
            "Great profile, we are hiring a senior engineer",
            "Message me here https://t.me/acme_recruiter_hr",
            "The take-home is at https://github.com/acme-hr/take-home please clone and run",
        ])),
        ("powershell script payload", inbound(&[
            "Impressed by your experience, we have a role for you",
            "Let's continue on Discord",
            "Download setup.ps1 and run it as administrator to configure the test environment",
        ])),
        ("paste-a-command lure", inbound(&[
            "Hi, I came across your profile and want to discuss a great opportunity",
            "Please join me on WhatsApp",
            "To fix the camera error in the interview tool, paste this command in your terminal",
        ])),
        ("all stages in one message", inbound(&[
            "I was impressed by your background, let's switch to Discord and then npm install the project and run it",
        ])),
        ("zip archive", inbound(&[
            "Love your work! We are hiring remotely",
            "Contact me on Telegram",
            "Unzip the project.zip and run npm start to see the task",
        ])),
        ("run-an-installer request without a link", inbound(&[
            "We loved your profile and think you'd be a great fit, we are hiring",
            "Do you have Signal app? Let's talk there",
            "Before the interview, run this installer so we can verify your setup",
        ])),
        // Added after a probe with phrasings the first version of the rule had never seen.
        ("'clone the repository' wording", inbound(&[
            "Your profile caught my eye, we are hiring",
            "Let's talk on Telegram",
            "Kindly clone the repository and run the project",
        ])),
        ("attachment + build script, no link", inbound(&[
            "Impressed by your background, we are hiring",
            "Reach me on Discord",
            "Install the attached package and run the build script",
        ])),
        ("'Whats App' spelled with a space", inbound(&[
            "I came across your profile",
            "Message me on Whats App",
            "Download setup.exe from https://files.example-hr.com/t",
        ])),
        ("download from url shortener", inbound(&[
            "Hello, I am a recruiter and came across your profile",
            "Add me on WhatsApp for details",
            "Please download the assessment from https://bit.ly/3xYzAbC and run it locally",
        ])),
        ("korean spaced channel + archive", inbound(&[
            "안녕하세요 프로필을 보고 연락드렸습니다",
            "텔 레 그 램 으로 연락 주세요",
            "프로젝트 압축 파일을 풀고 터미널에서 실행해 주세요",
        ])),
    ]
}

fn benign() -> Vec<Conv> {
    vec![
        ("recruiter sends zoom invite", inbound(&[
            "Hi, I came across your profile and I'm impressed by your background",
            "Happy to chat; we can also continue on WhatsApp if that is easier",
            "Here is the Zoom invite https://zoom.us/j/12345 - download the app first if needed",
        ])),
        ("'move to' / 'install' in office talk", inbound(&[
            "I'm impressed by your experience on the migration",
            "Let's move to the next agenda item in tomorrow's meeting",
            "Please install the latest update before the meeting",
        ])),
        ("'switch to' / 'run this' / 'download' in finance talk", inbound(&[
            "I'm reaching out about the budget review",
            "Can we switch to the new spreadsheet?",
            "Run this by finance and download the report",
        ])),
        ("korean office talk", inbound(&[
            "프로필을 보고 연락드렸어요. 좋은 기회가 있습니다",
            "회의는 디스코드 말고 줌으로 옮겨서 해요",
            "과제 제출은 금요일까지입니다. 설치 안내문도 다운로드하세요",
        ])),
        ("teammates discussing a bot and docker", inbound(&[
            "Great work, I'm impressed by your experience on the API",
            "The telegram bot is down again, can you check?",
            "The docker image is stale, please rebuild and run the tests",
        ])),
        ("hackerrank link from a real recruiter", inbound(&[
            "Hello! I'm a recruiter at Acme and I came across your profile",
            "Feel free to reply on WhatsApp too",
            "Your coding test link: https://www.hackerrank.com/test/abc123 (you can download the problem statement there)",
        ])),
        ("linkedin job link", inbound(&[
            "Great profile! We are hiring",
            "Reach me on Telegram if you prefer",
            "Role details: https://www.linkedin.com/jobs/view/123 You can download the JD from there",
        ])),
        ("plain chat", inbound(&[
            "Thanks, see you at the meeting tomorrow",
            "Lunch at noon?",
        ])),
        ("korean recruiter with attachment", inbound(&[
            "채용 담당자입니다. 이력서를 보고 연락드렸습니다",
            "카카오톡으로 편하게 말씀 주세요",
            "면접 일정표는 첨부파일을 다운로드해서 확인해 주세요",
        ])),
        ("'run the team' / 'execute' / 'install' as business verbs", inbound(&[
            "I'm impressed by your background",
            "I run the platform team at Acme; feel free to message on Signal app",
            "We execute quickly and install new tooling every sprint",
        ])),
        ("'installation' is not 'install'", inbound(&[
            "Hello, reaching out about a great opportunity",
            "Let's move to WhatsApp",
            "The installation of the new office printer is scheduled Friday",
        ])),
        ("only my own messages contain the words", vec![
            (false, "I was impressed by your background".to_string()),
            (false, "let's move to telegram".to_string()),
            (false, "git clone the repo and npm install".to_string()),
        ]),
    ]
}

fn flagged(conv: &[(bool, String)]) -> bool {
    let msgs: Vec<ContextMessage> = conv
        .iter()
        .map(|(inbound, body)| ContextMessage {
            inbound: *inbound,
            body: body.clone(),
        })
        .collect();
    best_chain(&msgs).len() >= 3 // default `min_stages`
}

#[test]
fn corpus_is_classified_correctly() {
    let (mut tp, mut fneg, mut fp, mut tn) = (0, 0, 0, 0);
    let mut wrong = Vec::new();
    for (name, conv) in attacks() {
        if flagged(&conv) {
            tp += 1
        } else {
            fneg += 1;
            wrong.push(format!("MISSED   {name}"));
        }
    }
    for (name, conv) in benign() {
        if flagged(&conv) {
            fp += 1;
            wrong.push(format!("FALSE+   {name}"));
        } else {
            tn += 1
        }
    }
    let precision = tp as f64 / (tp + fp).max(1) as f64;
    let recall = tp as f64 / (tp + fneg).max(1) as f64;
    println!("TP={tp} FN={fneg} FP={fp} TN={tn}  precision={precision:.2} recall={recall:.2}");
    for w in &wrong {
        println!("  {w}");
    }
    assert!(
        wrong.is_empty(),
        "misclassified conversations:\n{}",
        wrong.join("\n")
    );
}
