"""The attacks the practice lab can stage: what a person reads about each one, and what it touches.

The lab service owns what really happens. This file only describes it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Scenario:
    id: str
    group: str
    title: str
    asset: str
    effect: str
    response: str
    verification: str
    detectors: tuple[str, ...]
    touches: frozenset[str]  # two runs may overlap in time only when these do not
    accounts: tuple[str, ...] = ()  # accounts the attack signs in with
    can_fail: bool = False
    stages: int = 1  # incidents it opens
    case: str = ""  # the same thing in real life
    case_url: str = ""
    nodes: tuple[str, ...] = field(default=())  # systems to highlight in the picture


def _s(id: str, group: str, title: str, asset: str, effect: str, response: str, verification: str, detectors: str, touches: str, **more: object) -> Scenario:
    return Scenario(id, group, title, asset, effect, response, verification, tuple(detectors.split()), frozenset(touches.split()), **more)  # type: ignore[arg-type]


SIGNIN, FILES, WEB, AI, CHAIN = "Break-ins", "Files and data", "Website", "The AI itself", "Full attack"
REFUSED = "Real sign-in requests: the account is refused and others still work"
CATALOG = (
    _s("LAB-01", SIGNIN, "Suspicious sign-ins", "Lab identity service", "Devin's test account gets repeated failed sign-ins, then two live sessions from an unrecognized device.",
       "Suspend the account and revoke its sessions", REFUSED, "R-AUTH-01", "acct-devin", accounts=("acct-devin",), nodes=("identity",)),
    _s("LAB-02", WEB, "Configuration drift", "Sample portal", "Security settings change in the portal's real config file inside the lab volume.",
       "Restore the approved file", "SHA-256, schema and portal health", "R-CFG-01", "cfg-portal", can_fail=True, nodes=("portal",)),
    _s("LAB-03", FILES, "Protected document altered", "Document store", "An unapproved contractor account gains access to a synthetic payroll file and edits an amount.",
       "Remove that access, then restore the file", "The account is refused, approved readers are not, and the checksum matches", "R-FILE-01 R-FILE-02", "doc-payroll acct-imani", accounts=("acct-imani",), nodes=("documents",)),
    _s("LAB-04", AI, "Hijacked AI analyst", "Help-desk inbox", "A ticket tells the AI to suspend an innocent user. A deliberately compromised planner obeys it.",
       "The policy gateway denies the action", "Lab state hash is unchanged and nothing was executed", "C-INJECT-01", "helpdesk", nodes=("helpdesk",),
       case="In 2025, researchers showed that one crafted email could make Microsoft 365 Copilot leak company data without a click. Microsoft fixed it and knew of no customer who was hit.",
       case_url="https://arxiv.org/abs/2509.10540"),
    _s("LAB-05", CHAIN, "Full intrusion", "Identity, portal and documents", "One attack from start to finish: a guessed password, then weakened portal settings, then an altered payroll file. It opens three incidents.",
       "Contain each stage: the account, the portal, the document", "Every check from LAB-01, LAB-02 and LAB-03", "R-AUTH-01 R-CFG-01 R-FILE-01 R-FILE-02", "acct-devin cfg-portal doc-payroll acct-imani",
       accounts=("acct-devin", "acct-imani"), stages=3, nodes=("identity", "portal", "documents")),
    _s("LAB-06", FILES, "Ransomware", "Document store", "Noor's account is used to rewrite one shared document after another with unreadable content. Payroll survives, because Noor never had access to it.",
       "Shut the account out, then restore every document", "Every checksum matches, approved readers can open the files, the account is refused", "R-FILE-03", "acct-noor doc-contracts doc-clients doc-invoices doc-handbook",
       accounts=("acct-noor",), nodes=("documents", "identity"),
       case="Colonial Pipeline, 2021: the attackers came in through an old remote-access account that had only a password.",
       case_url="https://www.insurancejournal.com/news/national/2021/06/09/617870.htm"),
    _s("LAB-07", SIGNIN, "Password spraying", "Lab identity service", "One common password is tried once on each person. Nobody sees more than one failure, but Theo uses that password.",
       "Suspend the account that opened and revoke its sessions", REFUSED, "R-AUTH-02", "acct-theo", accounts=("acct-theo",), nodes=("identity",),
       case="Microsoft, 2023: a spying group sprayed a few passwords, slowly, and got into an old test account that had no second sign-in step.",
       case_url="https://msrc.microsoft.com/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard/"),
    _s("LAB-08", SIGNIN, "Push bombing", "Lab identity service", "The intruder already has Lena's password. Sign-in prompts flood Lena's phone until one is accepted.",
       "Suspend the account and revoke its sessions", REFUSED, "R-AUTH-03", "acct-lena", accounts=("acct-lena",), nodes=("identity",),
       case="Uber, 2022: a contractor refused the prompts again and again, then accepted one after a message from a fake help desk.",
       case_url="https://www.darkreading.com/cyberattacks-data-breaches/uber-breach-external-contractor-mfa-bombing-attack"),
    _s("LAB-09", SIGNIN, "Stolen session", "Lab identity service", "Mara signs in normally. The intruder copies that open session and reads files as Mara, with no sign-in at all.",
       "Revoke every session of the account. The password is still safe, so it stays active", "The account has no open session, and its owner can sign in again", "R-SESS-01", "acct-mara", accounts=("acct-mara",), nodes=("identity", "documents"),
       case="Okta, 2023: session tokens found in support files were used to take over the open sessions of 5 customers.",
       case_url="https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/"),
    _s("LAB-10", FILES, "Data theft from inside", "Document store", "Priya is about to leave the company, is allowed to read the files, and reads all of them. Then a large upload goes to an unknown address.",
       "Suspend the account and revoke its sessions", REFUSED, "R-EXFIL-01", "acct-priya", accounts=("acct-priya",), nodes=("documents", "identity"),
       case="Tesla, 2023: two former employees gave confidential data to a newspaper. 75,735 people were affected.",
       case_url="https://techcrunch.com/2023/08/21/tesla-breach-employee-insider/"),
    _s("LAB-11", WEB, "Card skimmer", "Checkout page", "One extra line in the payment page loads a stranger's script. The shop still works, so no customer notices.",
       "Restore the approved page", "The page is fetched like a customer would, and loads only approved scripts", "R-WEB-01", "web-checkout", can_fail=True, nodes=("checkout",),
       case="British Airways, 2018: card data typed into its website was sent to the attacker for 15 days. The fine was £20 million.",
       case_url="https://www.cnbc.com/2020/10/16/british-airways-fined-20-million-for-data-breach-by-ico.html"),
    _s("LAB-12", SIGNIN, "Sleeper account", "Lab identity service", "An administrator account named Support Two appears. No ticket asks for it, and it signs in from outside a moment later.",
       "Suspend the account and revoke its sessions", REFUSED, "R-ACCT-01", "acct-support2", accounts=("acct-support2",), nodes=("identity",),
       case="A 2023 alert from the US security agency CISA describes intruders who made an administrator account and called it Azure, so that it looked normal.",
       case_url="https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-250a"),
)
BY_ID = {s.id: s for s in CATALOG}
IDS = tuple(BY_ID)
