"""NULLYSIS threat taxonomy.

Defines the shared vocabulary used by intelligence layers.
These definitions are classifications, not detection rules.
"""

TAXONOMY_VERSION = "1.0.0"


# 1. WHAT TYPE OF THREAT IS INVOLVED?
THREAT_CATEGORIES = {
    "BANKING_FRAUD": "Fraud involving bank accounts, cards or banking services.",
    "PHISHING": "Attempts to obtain sensitive information through deceptive communication.",
    "IDENTITY_THEFT": "Attempts to obtain or misuse personal identity information.",
    "PAYMENT_FRAUD": "Deception intended to cause an unauthorised payment or transfer.",
    "RECRUITMENT_FRAUD": "Fraud involving fake jobs, recruitment or earning opportunities.",
    "IMPERSONATION": "Misrepresentation of an organisation, authority or individual.",
    "MALWARE_DELIVERY": "Attempts to deliver malicious files, applications or software.",
    "TECH_SUPPORT_FRAUD": "Deceptive technical support or customer-care interactions.",
    "COERCION": "Threats, intimidation or pressure intended to force an action.",
    "PRIZE_LOTTERY_FRAUD": "Fraud involving fake prizes, lotteries or rewards.",
    "COURIER_DELIVERY_FRAUD": "Fraud involving parcel, delivery or customs claims.",
    "INVESTMENT_FRAUD": "Deceptive investment, trading or guaranteed-return offers.",
    "SPAM_MARKETING": "Unsolicited promotional or marketing communication.",
    "BENIGN_COMMUNICATION": "Communication with no sufficient evidence of malicious intent.",
    "UNKNOWN": "Insufficient information to determine the threat category.",
}


# 2. HOW IS THE RECIPIENT BEING MANIPULATED?
ATTACK_TACTICS = {
    "URGENCY": "Creates pressure to act immediately.",
    "FEAR": "Uses negative consequences or threats to create fear.",
    "AUTHORITY_IMPERSONATION": "Uses a claimed official or institutional identity.",
    "TRUST_BUILDING": "Attempts to establish credibility before requesting action.",
    "GREED_INCENTIVE": "Uses attractive rewards, income or benefits.",
    "SCARCITY": "Claims an offer or opportunity is available for a limited time.",
    "SECRECY": "Instructs the recipient not to tell others.",
    "SOCIAL_PRESSURE": "Uses social approval, popularity or peer pressure.",
    "FINANCIAL_PRESSURE": "Uses payment deadlines, penalties or financial consequences.",
    "TECHNICAL_DECEPTION": "Uses misleading technical explanations or interfaces.",
    "EMOTIONAL_MANIPULATION": "Exploits emotional reactions to influence decisions.",
    "NONE_IDENTIFIED": "No specific manipulation tactic identified.",
}


# 3. WHAT IS THE LIKELY ATTACK OBJECTIVE?
ATTACK_OBJECTIVES = {
    "STEAL_CREDENTIALS": "Obtain passwords, login details or authentication credentials.",
    "STEAL_OTP": "Obtain a one-time password or verification code.",
    "STEAL_IDENTITY_DATA": "Obtain PAN, Aadhaar or other identity information.",
    "OBTAIN_PAYMENT": "Cause the recipient to transfer or pay money.",
    "ABUSE_UPI": "Manipulate UPI transactions, collect requests or payment approvals.",
    "INSTALL_MALWARE": "Cause installation or execution of malicious software.",
    "GAIN_DEVICE_ACCESS": "Obtain remote access or control of a device.",
    "HARVEST_PERSONAL_DATA": "Collect personal or contact information.",
    "PROMOTE_PRODUCT": "Generate sales, clicks or promotional engagement.",
    "DIVERT_COMMUNICATION": "Move the recipient to a fraudulent contact channel.",
    "UNKNOWN_OBJECTIVE": "The intended objective cannot yet be established.",
}


# 4. WHAT ASSETS MAY BE TARGETED?
TARGET_ASSETS = {
    "BANK_ACCOUNT": "Bank account access or information.",
    "PAYMENT_CARD": "Debit or credit card information.",
    "UPI_ACCOUNT": "UPI identifiers, credentials or transaction approval.",
    "PASSWORD": "Account passwords or login credentials.",
    "OTP": "One-time passwords and verification codes.",
    "PAN": "Permanent Account Number information.",
    "AADHAAR": "Aadhaar identity information.",
    "PERSONAL_IDENTITY": "Other personally identifiable information.",
    "DEVICE": "Device access, permissions or stored data.",
    "MONEY": "Funds or financial assets.",
    "EMAIL_ACCOUNT": "Email account access.",
    "SOCIAL_ACCOUNT": "Social media account access.",
    "UNKNOWN_ASSET": "Target asset not established.",
}


# 5. WHAT ACTION IS THE RECIPIENT BEING ASKED TO PERFORM?
REQUESTED_ACTIONS = {
    "CLICK_LINK": "Open a supplied link.",
    "CALL_NUMBER": "Call a supplied phone number.",
    "REPLY_MESSAGE": "Reply or send information.",
    "SHARE_OTP": "Disclose a verification code.",
    "SHARE_CREDENTIALS": "Submit login credentials.",
    "SHARE_IDENTITY_DOCUMENT": "Submit identity information or documents.",
    "MAKE_PAYMENT": "Pay or transfer money.",
    "APPROVE_PAYMENT": "Approve a payment or collect request.",
    "SCAN_QR": "Scan a QR code.",
    "INSTALL_APPLICATION": "Install an application or APK.",
    "ENABLE_PERMISSION": "Enable device or application permissions.",
    "DOWNLOAD_ATTACHMENT": "Download or open an attachment.",
    "SHARE_SCREEN": "Share screen or grant remote access.",
    "KEEP_SECRET": "Keep the interaction confidential.",
    "VISIT_OFFICIAL_CHANNEL": "Visit an independently identified official channel.",
    "NO_ACTION_REQUESTED": "No clear action requested.",
    "UNKNOWN_ACTION": "Requested action is unclear.",
}


# 6. CLAIMED ORGANISATION TYPES
ORGANISATION_TYPES = {
    "BANK": "Bank or financial institution.",
    "GOVERNMENT": "Government department or public authority.",
    "LAW_ENFORCEMENT": "Police or law-enforcement authority.",
    "COURIER": "Courier, logistics or postal service.",
    "EMPLOYER": "Employer or recruitment organisation.",
    "TELECOM": "Telecommunications provider.",
    "TECHNOLOGY": "Technology platform or service provider.",
    "PAYMENT_PROVIDER": "Payment service or financial technology provider.",
    "RETAIL": "Retailer or e-commerce organisation.",
    "UNKNOWN": "Organisation type not established.",
}


# 7. EVIDENCE AND VERIFICATION STATES
EVIDENCE_STATUSES = {
    "EXTRACTED": "Directly observed in submitted content.",
    "INFERRED": "Derived through interpretation or analysis.",
    "VERIFIED": "Confirmed by a reliable external source.",
    "UNVERIFIED": "Not independently confirmed.",
    "CONTRADICTED": "Conflicts with available reliable evidence.",
}


# 8. POSSIBLE INVESTIGATION VERDICTS
VERDICTS = {
    "BENIGN": "No sufficient evidence of malicious behaviour.",
    "SPAM": "Unwanted promotional or bulk communication.",
    "SUSPICIOUS": "Concerning indicators exist but evidence is incomplete.",
    "FRAUD": "Strong evidence of deceptive or fraudulent intent.",
    "UNKNOWN": "Insufficient evidence for a reliable assessment.",
}


# 9. USER INTERACTION STATES
USER_ACTION_STATES = {
    "RECEIVED": "Message received without reported interaction.",
    "CLICKED": "User reports opening a supplied link.",
    "INFORMATION_SHARED": "User reports sharing sensitive information.",
    "OTP_SHARED": "User reports disclosing an OTP.",
    "APP_INSTALLED": "User reports installing an application or file.",
    "PAYMENT_MADE": "User reports transferring or paying money.",
    "MULTIPLE_ACTIONS": "User reports multiple interactions.",
    "UNKNOWN": "Interaction status has not been established.",
}
