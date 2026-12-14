"""
Comprehensive Email Threat Dataset Generator
=============================================
Generates 10,000+ realistic, unstructured email samples across:
  - 12+ phishing/malicious categories
  - 8+ legitimate business email categories
  
Each sample is generated with realistic variation using:
  - Randomized sender names, domains, amounts, dates
  - Multiple writing styles (formal, casual, urgent, broken-English)
  - Real-world attack vector diversity (BEC, ATO, credential harvest,
    invoice fraud, delivery scam, tax scam, tech support, sextortion, etc.)
  - India-specific scam patterns (Aadhaar, PAN, UPI, SBI, IRCTC, etc.)
  - Legitimate business variety (meetings, reports, newsletters, shipping, etc.)

Output: data/threat_dataset.csv  (text, label, category)
"""

import csv
import random
import os
import string
from datetime import datetime, timedelta

random.seed(42)

# ============================================================
# RANDOMIZATION HELPERS
# ============================================================

FIRST_NAMES = [
    "James", "Mary", "Robert", "Jennifer", "Michael", "Linda", "David", "Sarah",
    "Richard", "Jessica", "William", "Karen", "Charles", "Nancy", "Thomas", "Lisa",
    "Daniel", "Betty", "Matthew", "Emily", "Raj", "Priya", "Arun", "Sneha",
    "Vikram", "Ananya", "Suresh", "Deepa", "Amit", "Pooja", "Rahul", "Divya",
    "Mohammed", "Fatima", "Ahmed", "Aisha", "Omar", "Zainab", "Wei", "Mei",
    "Yuki", "Haruto", "Carlos", "Maria", "Pierre", "Sophie", "Klaus", "Anna",
    "Ivan", "Olga", "Stefan", "Elena", "Pavel", "Natasha", "Dmitri", "Svetlana"
]

LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
    "Wilson", "Anderson", "Taylor", "Thomas", "Moore", "Jackson", "Martin", "Lee",
    "Kumar", "Sharma", "Patel", "Singh", "Gupta", "Agarwal", "Joshi", "Mehta",
    "Verma", "Reddy", "Nair", "Iyer", "Desai", "Chauhan", "Khan", "Ali",
    "Chen", "Wang", "Liu", "Zhang", "Tanaka", "Yamamoto", "Mueller", "Fischer",
    "Petrov", "Ivanov", "Rodriguez", "Martinez", "Dubois", "Bernard", "Rossi", "Ferrari"
]

COMPANIES = [
    "Acme Corp", "GlobalTech Solutions", "Pinnacle Industries", "Horizon Enterprises",
    "Summit Financial Group", "Sterling Associates", "Vanguard Systems", "Apex Dynamics",
    "Meridian Holdings", "Atlas Digital", "Quantum Innovations", "Nexus Partners",
    "Reliance Industries", "Tata Consultancy", "Infosys Technologies", "Wipro Limited",
    "Mahindra Group", "Bajaj Finserv", "HDFC Securities", "ICICI Prudential",
    "ByteDance Corp", "CloudFlare Inc", "DataBridge Analytics", "TechStar Global",
    "Falcon Enterprises", "Phoenix Group", "Omega Services", "Delta Logistics"
]

EXEC_TITLES = [
    "CEO", "CFO", "CTO", "COO", "Managing Director", "Vice President",
    "Director of Finance", "Head of Operations", "Chief Revenue Officer",
    "General Manager", "Executive Director", "Senior Vice President",
    "Chairman", "President", "Partner", "Chief Strategy Officer"
]

DEPARTMENTS = [
    "Human Resources", "Information Technology", "Finance", "Accounting",
    "Legal", "Compliance", "Operations", "Sales", "Marketing", "Engineering",
    "Customer Support", "Procurement", "Supply Chain", "Risk Management"
]

BANKS = [
    "State Bank of India", "HDFC Bank", "ICICI Bank", "Axis Bank",
    "Punjab National Bank", "Bank of Baroda", "Canara Bank", "Union Bank",
    "Chase Bank", "Bank of America", "Wells Fargo", "Citibank",
    "HSBC", "Barclays", "Deutsche Bank", "Standard Chartered",
    "Royal Bank of Scotland", "BNP Paribas", "Credit Suisse", "UBS"
]

BRANDS = [
    "Microsoft", "Apple", "Google", "Amazon", "Netflix", "PayPal",
    "Facebook", "Instagram", "WhatsApp", "Spotify", "LinkedIn",
    "Dropbox", "Adobe", "Zoom", "Salesforce", "Slack", "Twitter",
    "eBay", "Uber", "DoorDash", "Flipkart", "Paytm", "PhonePe",
    "Swiggy", "Zomato", "MakeMyTrip", "Ola", "BigBasket"
]

CURRENCIES = ["$", "Rs.", "EUR", "GBP", "AED"]

THREAT_DOMAINS = [
    "secure-verify-login.com", "account-update-portal.net", "banking-security-alert.org",
    "confirm-identity-now.com", "urgent-action-required.net", "password-reset-portal.xyz",
    "verify-account-info.top", "login-secure-check.club", "update-payment-now.info",
    "claim-refund-today.site", "service-notification-alert.work", "security-center-verify.click"
]


def rnd_name():
    return f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}"

def rnd_first():
    return random.choice(FIRST_NAMES)

def rnd_company():
    return random.choice(COMPANIES)

def rnd_brand():
    return random.choice(BRANDS)

def rnd_bank():
    return random.choice(BANKS)

def rnd_title():
    return random.choice(EXEC_TITLES)

def rnd_dept():
    return random.choice(DEPARTMENTS)

def rnd_amount():
    cur = random.choice(CURRENCIES)
    amt = random.choice([
        f"{random.randint(50, 999):,}",
        f"{random.randint(1000, 9999):,}",
        f"{random.randint(10000, 99999):,}",
        f"{random.randint(100, 9999):,}.{random.randint(0,99):02d}"
    ])
    return f"{cur}{amt}"

def rnd_date(days_ahead_max=30):
    d = datetime.now() + timedelta(days=random.randint(0, days_ahead_max))
    return d.strftime(random.choice(["%B %d, %Y", "%d/%m/%Y", "%m-%d-%Y", "%d %b %Y"]))

def rnd_invoice():
    prefix = random.choice(["INV", "PO", "TXN", "REC", "PAY", "REF"])
    return f"{prefix}-{random.randint(2024,2026)}-{random.randint(1000,99999)}"

def rnd_id():
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=random.randint(6,10)))

def rnd_email():
    return f"{random.choice(FIRST_NAMES).lower()}.{random.choice(LAST_NAMES).lower()}@{random.choice(['gmail.com','yahoo.com','outlook.com','hotmail.com','protonmail.com'])}"

def rnd_phone():
    return f"+{random.choice(['1','91','44','971','86'])}-{random.randint(100,999)}-{random.randint(100,999)}-{random.randint(1000,9999)}"

def rnd_ip():
    return f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def rnd_ticket():
    return f"#{random.randint(10000,99999)}"

def broken_english(text):
    """Randomly introduce grammar errors typical of scam emails."""
    replacements = [
        ("please", random.choice(["kindly", "pls", "plz", "please kindly"])),
        ("immediately", random.choice(["immediatly", "imediately", "urgently", "as soon"])),
        ("your account", random.choice(["you account", "your acct", "ur account"])),
        ("click", random.choice(["clik", "click", "press"])),
        ("verify", random.choice(["verifiy", "varify", "confirm"])),
        ("password", random.choice(["pasword", "passw0rd", "passwd"])),
        ("Dear", random.choice(["Dear", "Respected", "Esteemed", "Dear Valued"])),
    ]
    result = text
    if random.random() < 0.3:
        for old, new in random.sample(replacements, min(3, len(replacements))):
            result = result.replace(old, new, 1)
    return result


# ============================================================
# PHISHING / MALICIOUS TEMPLATE GENERATORS (label=1)
# ============================================================

def gen_credential_harvest():
    """Account credential harvesting phishing."""
    brand = rnd_brand()
    templates = [
        f"Dear Customer,\n\nWe have detected unusual activity on your {brand} account. To protect your information, we need you to verify your identity immediately.\n\nPlease click the secure link below to confirm your account details:\nhttps://{brand.lower().replace(' ','-')}-verify.{random.choice(THREAT_DOMAINS).split('.')[-1]}/auth\n\nIf you do not verify within 24 hours, your account will be permanently suspended.\n\nSecurity Team\n{brand}",

        f"IMPORTANT: Your {brand} account password has expired.\n\nDue to our updated security policy, all users must reset their passwords before {rnd_date()}.\n\nReset your password now: https://secure-{brand.lower()}-login.com/reset?id={rnd_id()}\n\nFailure to comply will result in account termination.\n\nBest regards,\n{brand} IT Security",

        f"Subject: Action Required - Suspicious Login Attempt\n\nHello,\n\nSomeone attempted to access your {brand} account from {random.choice(['Moscow, Russia', 'Lagos, Nigeria', 'Shenzhen, China', 'Unknown Location'])} at {random.randint(1,12)}:{random.randint(10,59)} AM.\n\nIP Address: {rnd_ip()}\nDevice: {random.choice(['Windows PC', 'Android Phone', 'Mac Desktop', 'Linux Server'])}\n\nIf this was not you, secure your account immediately:\nhttps://accounts-{brand.lower()}.{random.choice(['xyz','top','club'])}/secure\n\nDo NOT ignore this message.",

        f"Your {brand} subscription has been suspended due to a billing issue.\n\nWe were unable to process your payment of {rnd_amount()} for your {random.choice(['Premium', 'Professional', 'Enterprise', 'Plus'])} plan.\n\nUpdate your payment information within the next 48 hours to avoid service interruption:\nhttps://billing-{brand.lower()}-update.com/payment/{rnd_id()}\n\nThank you,\n{brand} Billing Department",

        f"Notification: Your {brand} account login credentials need to be confirmed.\n\nAs part of our annual security review, we are requiring all users to re-confirm their login information.\n\nPlease enter your current username and password at the link below:\nhttps://{brand.lower()}-security-review.net/confirm\n\nThis is a mandatory requirement. Accounts that have not been confirmed by {rnd_date()} will be deactivated.\n\n{brand} Security Team",
    ]
    return broken_english(random.choice(templates))


def gen_bec_wire_fraud():
    """Business Email Compromise / Wire transfer fraud."""
    sender_name = rnd_name()
    sender_title = rnd_title()
    company = rnd_company()
    amount = rnd_amount()
    templates = [
        f"Hi,\n\nI need you to process an urgent wire transfer of {amount} to a vendor. This is time-sensitive and needs to be completed today before the bank closes.\n\nPlease use the following details:\nBank: {rnd_bank()}\nAccount Number: {random.randint(10000000, 99999999)}\nRouting Number: {random.randint(100000, 999999)}\nBeneficiary: {rnd_name()}\n\nI am in a meeting and cannot be reached by phone. Please handle this quietly and confirm once done.\n\n{sender_name}\n{sender_title}, {company}",

        f"From the desk of {sender_name}, {sender_title}\n\n{rnd_first()},\n\nI need your assistance with a confidential financial matter. We need to make an urgent payment of {amount} to settle an outstanding obligation.\n\nPlease initiate the transfer immediately and share the confirmation receipt with me via this email only. Do not discuss this with anyone else as it is a sensitive business matter.\n\nThe bank details will follow in the next email.\n\nRegards,\n{sender_name}",

        f"URGENT - {sender_title} REQUEST\n\n{rnd_first()}, are you at your desk? I need you to process a payment right away.\n\nWe have an overdue invoice for {amount} that must be settled TODAY or we risk losing a critical vendor relationship.\n\nPlease wire the funds to:\nAccount: {random.randint(1000000, 9999999)}\nIFSC: {random.choice(['HDFC','ICIC','SBIN','UTIB'])}{random.randint(1000000,9999999)}\nName: {rnd_name()}\n\nDo this immediately. I'll reimburse the department budget later.\n\n- {sender_name}",

        f"Good morning,\n\nThis is {sender_name}, {sender_title} at {company}. I am reaching out because I need you to handle an acquisition payment of {amount} on behalf of the company.\n\nOur regular finance contact is unavailable and this payment cannot wait. Please process this through our standard banking channel.\n\nI am currently traveling and unreachable by phone. Please confirm completion via email.\n\nThank you for your immediate attention.\n\n{sender_name}\n{sender_title}\n{company}",
    ]
    return broken_english(random.choice(templates))


def gen_invoice_fraud():
    """Fake invoice / payment request scam."""
    invoice = rnd_invoice()
    amount = rnd_amount()
    company = rnd_company()
    templates = [
        f"Dear Accounts Payable,\n\nPlease find attached invoice {invoice} for {amount} for services rendered during {random.choice(['Q1','Q2','Q3','Q4'])} {random.randint(2024,2026)}.\n\nThis invoice is now {random.randint(5,45)} days overdue. Please process payment immediately to avoid late fees and potential service disruption.\n\nPayment can be made via wire transfer to:\nBank: {rnd_bank()}\nAccount: {random.randint(10000000,99999999)}\nSWIFT: {rnd_id()}\n\nIf you have any questions, contact our billing department.\n\nRegards,\n{rnd_name()}\nBilling Manager, {company}",

        f"OVERDUE NOTICE - {invoice}\n\nDear Sir/Madam,\n\nOur records show that your payment of {amount} for invoice {invoice} is past due. This is our final notice before we escalate to our collections department.\n\nRemit payment within 5 business days to avoid:\n- Additional late fees of 18% per annum\n- Suspension of services\n- Legal proceedings\n\nPayment link: https://pay-invoice-{random.choice(THREAT_DOMAINS)}/{rnd_id()}\n\nAccounts Receivable\n{company}",

        f"Invoice Reminder\n\nHello,\n\nThis is a friendly reminder that invoice {invoice} dated {rnd_date()} for {amount} remains unpaid.\n\nOur updated banking details (effective this quarter):\nNew Account Number: {random.randint(10000000,99999999)}\nNew Routing: {random.randint(100000,999999)}\nBank: {rnd_bank()}\n\nPlease ensure future payments use these updated details.\n\nBest,\n{rnd_name()}\n{company}",
    ]
    return broken_english(random.choice(templates))


def gen_gift_card_scam():
    """Gift card purchase request (common BEC variant)."""
    sender_name = rnd_name()
    sender_title = rnd_title()
    card_type = random.choice(["iTunes", "Google Play", "Amazon", "Steam", "Walmart", "Target", "eBay"])
    amount = random.choice(["$100", "$200", "$250", "$500"])
    count = random.randint(3, 10)
    templates = [
        f"Hi,\n\nI need you to help me purchase {count} {card_type} gift cards of {amount} each for a client appreciation event. I need them urgently.\n\nPlease buy them from the nearest store and send me photos of the card numbers and PINs via email. I'll reimburse you from the petty cash fund.\n\nDon't tell anyone about this yet as it's a surprise for the team.\n\nThank you,\n{sender_name}\n{sender_title}",

        f"{rnd_first()},\n\nAre you available? I have an urgent request. I need {count} x {amount} {card_type} gift cards purchased immediately for a client. I'm stuck in meetings all day.\n\nBuy them, scratch the backs, and email me clear photos of the codes. Total budget is {amount[0]}{count * int(amount[1:])}.\n\nI'll authorize the reimbursement as soon as I'm free.\n\nSent from my iPhone\n{sender_name}, {sender_title}",

        f"URGENT REQUEST\n\nI need gift cards for a last-minute incentive program. Please purchase the following:\n\n- {count} x {card_type} gift cards at {amount} each\n\nOnce purchased, please email the redemption codes directly to me. This needs to be done within the next 2 hours.\n\nDo not use the company credit card - use personal funds and submit for reimbursement.\n\nThanks,\n{sender_name}\n{sender_title}, {rnd_company()}",
    ]
    return broken_english(random.choice(templates))


def gen_delivery_scam():
    """Package delivery / shipping fee scam."""
    carrier = random.choice(["FedEx", "UPS", "DHL", "USPS", "India Post", "Blue Dart", "Delhivery", "Royal Mail", "Australia Post"])
    tracking = rnd_id()
    templates = [
        f"Dear Customer,\n\nYour package (Tracking: {tracking}) could not be delivered today due to an incomplete address. A small redelivery fee of {random.choice(['$1.99','$2.50','$3.95','Rs.49','Rs.99'])} is required.\n\nSchedule redelivery: https://{carrier.lower().replace(' ','')}-redelivery.{random.choice(['xyz','top','club'])}/track/{tracking}\n\nIf not resolved within 48 hours, your package will be returned to sender.\n\n{carrier} Customer Service\nTracking ID: {tracking}",

        f"Notification from {carrier}\n\nWe attempted delivery of your shipment {tracking} but were unable to complete it. Your package is being held at our sorting facility.\n\nTo release your package, please confirm your delivery address and pay the customs/handling fee of {rnd_amount()}.\n\nConfirm delivery: https://track-{carrier.lower().replace(' ','')}.com/release/{rnd_id()}\n\nThis link expires in 24 hours.\n\n{carrier} Logistics",

        f"{carrier} ALERT: Package Held\n\nTracking Number: {tracking}\nStatus: HELD - Action Required\n\nYour international shipment has been held at customs. An import duty of {rnd_amount()} must be paid before release.\n\nPay duty now: https://customs-clearance-{random.choice(['portal','hub','center'])}.com/{rnd_id()}\n\nAvoid return to origin. Pay within 3 business days.\n\nCustoms Department\n{carrier}",
    ]
    return broken_english(random.choice(templates))


def gen_tax_scam():
    """Tax/government impersonation scam."""
    templates = [
        f"NOTICE FROM THE INCOME TAX DEPARTMENT\n\nDear Taxpayer,\n\nPAN: {random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.randint(1000,9999)}{random.choice(string.ascii_uppercase)}\n\nOur records show that you have outstanding tax dues of {rnd_amount()} for Assessment Year {random.randint(2022,2026)}-{random.randint(2023,2027)}.\n\nFailure to pay within 7 days will result in:\n- Attachment of bank accounts\n- Legal prosecution under Section 276C\n- Penalty of 300% of the tax due\n\nPay now: https://incometax-efiling-gov.{random.choice(['xyz','top'])}/pay/{rnd_id()}\n\nIncome Tax Department\nGovernment of India",

        f"INTERNAL REVENUE SERVICE\nNotice Number: {rnd_id()}\n\nDear Taxpayer,\n\nThis is your final notice regarding unpaid federal taxes of {rnd_amount()}.\n\nIf payment is not received within 72 hours, we will:\n1. Issue an arrest warrant\n2. Suspend your Social Security Number\n3. Freeze all bank accounts\n\nTo resolve this matter immediately, call {rnd_phone()} or visit:\nhttps://irs-payment-{random.choice(THREAT_DOMAINS)}/{rnd_id()}\n\nThis is a time-sensitive legal matter. Do not ignore.\n\nIRS Collections Division",

        f"Notice: GST Registration Cancellation Warning\n\nDear Business Owner,\n\nGSTIN: {random.randint(10,99)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.randint(1000,9999)}{random.choice(string.ascii_uppercase)}{random.randint(1,9)}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}\n\nYour GST registration is under review for cancellation due to non-filing of returns for {random.randint(2,6)} consecutive months.\n\nSubmit your compliance documents immediately at:\nhttps://gst-portal-verification.{random.choice(['xyz','top','info'])}/verify/{rnd_id()}\n\nFailing to respond within 48 hours will result in permanent cancellation.\n\nGST Network Administration",
    ]
    return broken_english(random.choice(templates))


def gen_tech_support_scam():
    """Fake tech support / security alert scam."""
    brand = rnd_brand()
    templates = [
        f"{brand} Security Center\n\nCRITICAL ALERT: Your computer has been compromised!\n\nWe have detected {random.randint(3,15)} malware threats on your system that are actively stealing your personal data including:\n- Banking credentials\n- Personal photos\n- Social Security / Aadhaar number\n- Saved passwords\n\nCall our certified technicians immediately: {rnd_phone()}\n\nDO NOT turn off your computer or you may lose all data.\n\nError Code: {rnd_id()}\n\n{brand} Security Team",

        f"Windows Defender Alert\n\nYour PC is infected with {random.randint(3,12)} virus(es)!\n\nThreat Level: CRITICAL\nThreat Type: Trojan.GenericKD.{random.randint(10000,99999)}\n\nYour personal and financial data is at risk. Immediate action required.\n\nContact Microsoft Certified Support: {rnd_phone()}\nOr visit: https://microsoft-support-{random.choice(['center','help','portal'])}.{random.choice(['xyz','top'])}/{rnd_id()}\n\nSubscription ID: {rnd_id()}\n\nIgnoring this alert may result in permanent data loss.",

        f"URGENT: Your {brand} subscription payment of {rnd_amount()} has been auto-renewed.\n\nIf you did NOT authorize this charge, call immediately to cancel and receive a full refund:\n\nRefund Helpline: {rnd_phone()}\nTransaction ID: {rnd_id()}\n\nYou have 24 hours to dispute this charge. After that, the payment will be processed and cannot be reversed.\n\n{brand} Billing Support",
    ]
    return broken_english(random.choice(templates))


def gen_lottery_advance_fee():
    """Lottery / inheritance / advance fee fraud."""
    templates = [
        f"CONGRATULATIONS!!!\n\nYou have been selected as the winner of the {random.choice(['International','Global','World','United Nations','European'])} {random.choice(['Lottery','Prize Draw','Email Sweepstakes','Lucky Draw'])} {random.randint(2024,2026)}!\n\nPrize Amount: {rnd_amount()}\nReference Number: {rnd_id()}\nBatch Number: {rnd_id()}\n\nTo claim your prize, contact our claims agent:\nName: {rnd_name()}\nEmail: {rnd_email()}\nPhone: {rnd_phone()}\n\nYou will need to pay a processing fee of {random.choice(['$99','$199','$499','Rs.999','Rs.4999'])} to release your funds.\n\nThis is NOT a joke. You have 5 days to claim your prize.\n\nCongratulations once again!",

        f"Dear {rnd_first()},\n\nI am Barrister {rnd_name()} from {random.choice(['London','Geneva','Lagos','Dubai','Hong Kong'])}. I am contacting you regarding an unclaimed inheritance of {rnd_amount()} left by a deceased client who shares your surname.\n\nAfter extensive research, you have been identified as the next of kin. The funds are currently held in a secure account at {rnd_bank()}.\n\nTo initiate the transfer, I require:\n1. Your full legal name\n2. A copy of your passport/ID\n3. Your bank account details\n4. A processing fee of {rnd_amount()}\n\nThis matter requires utmost confidentiality. Please respond immediately.\n\nRegards,\nBarrister {rnd_name()}\n{random.choice(['London','Geneva','Lagos'])} Legal Chambers",

        f"UNITED NATIONS COMPENSATION FUND\n\nAttention: {rnd_first()}\n\nAfter careful review by the UN Compensation Committee, you have been approved to receive a compensation payment of {rnd_amount()} as a victim of internet fraud.\n\nTo receive your payment, provide:\n- Full Name\n- Address\n- Phone Number\n- Bank Details\n\nContact: {rnd_name()}, UN Payment Officer\nEmail: {rnd_email()}\n\nYou must respond within 72 hours.\n\nUnited Nations Office\n{random.choice(['New York','Geneva','Vienna'])}",
    ]
    return broken_english(random.choice(templates))


def gen_india_specific_scam():
    """India-specific scam patterns: Aadhaar, PAN, UPI, SBI, IRCTC, etc."""
    templates = [
        f"Dear Customer,\n\nYour Aadhaar number linked with {rnd_bank()} has been flagged for re-verification under UIDAI guidelines.\n\nIf not verified within 24 hours, your bank account will be frozen.\n\nVerify now: https://aadhaar-ekyc-verification.{random.choice(['xyz','top'])}/{rnd_id()}\n\nYou will need:\n- Aadhaar Number\n- Bank Account Number\n- Mobile OTP\n\nUIDAI Helpline: {rnd_phone()}\n\nUIDAI / {rnd_bank()} Joint Verification Cell",

        f"SBI Alert: Dear Customer, your SBI account XXXX{random.randint(1000,9999)} will be blocked today. Please update your PAN card immediately by clicking: https://sbi-pan-update.{random.choice(['xyz','top','info'])}/{rnd_id()}\n\nIgnoring this message will result in permanent account deactivation.\n\n- SBI Digital Banking",

        f"IRCTC Refund Alert\n\nDear Passenger,\n\nYou are eligible for a refund of Rs.{random.randint(500,5000)} for your cancelled booking (PNR: {random.randint(1000000000,9999999999)}).\n\nClaim your refund: https://irctc-refund-{random.choice(['portal','center'])}.{random.choice(['xyz','top'])}/{rnd_id()}\n\nProvide your UPI ID or bank account details to receive the refund within 24 hours.\n\nIRCTC Customer Support\nMinistry of Railways",

        f"Your PhonePe/Paytm wallet has been credited with Rs.{random.randint(1000,10000)} cashback.\n\nTo claim, enter your UPI PIN at:\nhttps://upi-cashback-claim.{random.choice(['xyz','top'])}/{rnd_id()}\n\nOffer valid for 12 hours only. Don't miss out!\n\n{random.choice(['PhonePe','Paytm','Google Pay'])} Rewards Team",

        f"EPFO Alert: Your PF account (UAN: {random.randint(100000000000,999999999999)}) KYC is pending.\n\nUpdate Aadhaar and PAN linkage before {rnd_date()} to avoid withdrawal freeze.\n\nUpdate now: https://epfo-kyc-update.{random.choice(['xyz','info'])}/{rnd_id()}\n\nEPFO Member Services",
    ]
    return broken_english(random.choice(templates))


def gen_sextortion_blackmail():
    """Sextortion / blackmail scam."""
    templates = [
        f"I know what you've been doing.\n\nI have installed malware on your device through a compromised website you visited. I have access to your webcam, browser history, and all your files.\n\nI have recorded video of you during your private moments. If you do not pay {rnd_amount()} in Bitcoin to the following wallet address within 48 hours, I will send the video to all your contacts.\n\nBitcoin Wallet: {rnd_id()}{rnd_id()}\n\nDo NOT contact the police. I am monitoring your activity. Once payment is received, all materials will be deleted.\n\nYou have been warned. The clock is ticking.",

        f"Hello,\n\nI am a member of an international hacking group. We have compromised your email account and your device.\n\nPassword we found: {random.choice(['p@ssw0rd','123456','qwerty','welcome1','letmein'])}\n\nWe have access to:\n- Your email\n- Your camera\n- Your browsing history\n- Your social media accounts\n\nPay {rnd_amount()} in cryptocurrency within 72 hours or we will expose everything to your family, friends, and employer.\n\nWallet: {rnd_id()}{rnd_id()}\n\nThis is not a bluff. We are watching.",
    ]
    return random.choice(templates)


def gen_job_scam():
    """Fake job offer / recruitment scam."""
    company = rnd_company()
    templates = [
        f"Congratulations!\n\nAfter reviewing your resume on {random.choice(['LinkedIn','Indeed','Naukri.com','Monster','Glassdoor'])}, we are pleased to offer you the position of {random.choice(['Remote Data Entry Specialist','Customer Service Representative','Virtual Assistant','Marketing Coordinator','Business Development Associate'])} at {company}.\n\nSalary: {rnd_amount()}/month\nWork: Remote / Work from Home\nHours: Flexible\n\nTo proceed with onboarding, please:\n1. Pay the registration/training fee of {random.choice(['$99','$199','Rs.999','Rs.2999'])}\n2. Send a copy of your ID and bank details\n3. Complete the attached employment form\n\nReply to: {rnd_email()}\n\nHR Department\n{company}",

        f"Dear Candidate,\n\nYou have been shortlisted for a {random.choice(['Data Analyst','Software Developer','Project Manager','Content Writer'])} position at {company}.\n\nCompensation: {rnd_amount()} per annum\nJoining: Immediate\n\nTo confirm your selection, please transfer the security deposit of {rnd_amount()} which will be fully refunded on your first day.\n\nBank Details:\nAccount: {random.randint(10000000,99999999)}\nIFSC: {random.choice(['HDFC','ICIC','SBIN'])}{random.randint(1000000,9999999)}\n\nRespond within 24 hours to secure your position.\n\n{rnd_name()}\nRecruitment Manager, {company}",
    ]
    return broken_english(random.choice(templates))


def gen_romance_scam():
    """Romance / dating scam patterns."""
    name = rnd_name()
    templates = [
        f"Hello dear,\n\nMy name is {name}. I came across your profile and felt a deep connection. I am a {random.choice(['military officer','doctor','engineer','business owner'])} currently stationed in {random.choice(['Syria','Afghanistan','oil rig in North Sea','UN peacekeeping mission'])}.\n\nI have been feeling lonely and would love to get to know you better. I believe we could have something special together.\n\nUnfortunately, I need some financial help to come visit you. My accounts have been frozen due to {random.choice(['military regulations','international sanctions','banking error'])}. Could you help me with {rnd_amount()} for travel expenses? I will repay you double when I arrive.\n\nPlease send the money via:\n{random.choice(['Western Union','MoneyGram','Bitcoin','Wire Transfer'])}\n\nWith love,\n{name}",
    ]
    return random.choice(templates)


def gen_malware_attachment():
    """Emails designed to trick users into opening malicious attachments."""
    templates = [
        f"Dear {rnd_first()},\n\nPlease review the attached document regarding the updated {random.choice(['salary structure','company policy','health insurance plan','tax filing','performance bonus'])} for {random.choice(['Q1','Q2','Q3','Q4'])} {random.randint(2024,2026)}.\n\nFilename: {random.choice(['Document','Report','Invoice','Statement','Notice'])}_{rnd_id()}.{random.choice(['docm','xlsm','pdf.exe','zip','iso','html'])}\n\nThis requires your immediate attention and signature.\n\n{rnd_name()}\n{rnd_dept()} Department\n{rnd_company()}",

        f"LEGAL NOTICE\n\nCase Number: {rnd_id()}\n\nYou are hereby notified of legal proceedings filed against you. Details are in the attached document.\n\nPlease review the attached court order and respond within 5 business days.\n\nAttachment: Court_Order_{rnd_id()}.{random.choice(['docm','pdf.exe','zip'])}\n\nLegal Department\n{random.choice(['District Court','High Court','Federal Court'])}",

        f"Voicemail Notification\n\nYou have {random.randint(1,5)} new voicemail message(s).\n\nCaller: {rnd_phone()}\nDuration: {random.randint(1,5)} minutes\nDate: {rnd_date()}\n\nListen to your voicemail: [Attachment: Voicemail_{rnd_id()}.{random.choice(['wav.exe','mp3.scr','html'])}]\n\nAutomated Voicemail System",
    ]
    return broken_english(random.choice(templates))


def gen_crypto_scam():
    """Cryptocurrency investment / airdrop scam."""
    templates = [
        f"EXCLUSIVE BITCOIN OPPORTUNITY\n\nDear Investor,\n\nOur AI-powered trading platform has consistently delivered {random.randint(200,500)}% returns for our members.\n\nInvest as little as {rnd_amount()} today and watch your portfolio grow!\n\nBenefits:\n- Guaranteed daily returns of {random.randint(5,15)}%\n- 24/7 automated trading\n- Withdraw anytime\n- {random.randint(10000,50000)}+ active users\n\nRegister now: https://crypto-invest-{random.choice(['pro','ai','hub','elite'])}.{random.choice(['xyz','top','club'])}/{rnd_id()}\n\nLimited spots available. Join before {rnd_date()}.\n\n{rnd_name()}\nSenior Investment Advisor",

        f"Congratulations! You have received an airdrop of {random.randint(100,10000)} {random.choice(['USDT','ETH','BTC','SOL','DOGE'])} tokens!\n\nClaim your tokens now before they expire:\nhttps://claim-{random.choice(['airdrop','token','crypto'])}.{random.choice(['xyz','top'])}/{rnd_id()}\n\nConnect your wallet to receive the tokens instantly.\n\nNote: A small gas fee of {random.choice(['0.01 ETH','0.005 BTC','$25 USDT'])} is required to process the claim.\n\nCrypto Rewards Network",
    ]
    return random.choice(templates)


def gen_healthcare_scam():
    """Health insurance / medicare / pharmacy scam."""
    templates = [
        f"URGENT: Your {random.choice(['health insurance','Medicare','Medicaid','Ayushman Bharat'])} coverage will lapse on {rnd_date()}.\n\nTo continue your coverage and avoid a gap in your medical insurance, you must re-enroll immediately.\n\nRe-enroll now: https://health-coverage-{random.choice(['renewal','update'])}.{random.choice(['xyz','top'])}/{rnd_id()}\n\nYou will need:\n- Policy Number\n- Social Security / Aadhaar Number\n- Date of Birth\n- Bank Details for premium payment\n\nCall: {rnd_phone()} for assistance\n\n{random.choice(['National Health Authority','CMS','Blue Cross Blue Shield'])}",

        f"Dear Patient,\n\nYour prescription from {random.choice(['Dr. Smith','Dr. Patel','Dr. Johnson','Dr. Kumar'])} is ready for {random.randint(50,90)}% off at our certified online pharmacy.\n\nOrder now with free shipping:\nhttps://pharmacy-discount-{random.choice(['rx','meds','health'])}.{random.choice(['xyz','top','club'])}/{rnd_id()}\n\nNo prescription verification needed. All medications FDA approved.\n\nOnline Pharmacy Services",
    ]
    return broken_english(random.choice(templates))


# ============================================================
# LEGITIMATE EMAIL TEMPLATE GENERATORS (label=0)
# ============================================================

def gen_legit_meeting():
    """Legitimate meeting/calendar email."""
    templates = [
        f"Hi team,\n\nJust a quick reminder about our {random.choice(['weekly standup','sprint retrospective','project sync','quarterly review','brainstorming session'])} tomorrow at {random.randint(9,17)}:{random.choice(['00','15','30'])} {random.choice(['AM','PM'])}.\n\nAgenda:\n- {random.choice(['Project status updates','Q3 deliverables review','New feature discussion','Bug triage','Sprint planning'])}\n- {random.choice(['Team capacity planning','Resource allocation','Client feedback review','Performance metrics'])}\n- Open discussion\n\nPlease come prepared with your updates.\n\nBest,\n{rnd_name()}\n{rnd_dept()}, {rnd_company()}",

        f"Meeting Invitation: {random.choice(['Product Design Review','Architecture Discussion','Stakeholder Presentation','Team Offsite Planning'])}\n\nDate: {rnd_date()}\nTime: {random.randint(9,16)}:{random.choice(['00','30'])} - {random.randint(10,18)}:{random.choice(['00','30'])}\nLocation: {random.choice(['Conference Room A','Zoom Link','Teams Meeting','Building 2, Room 301','Google Meet'])}\n\nHi {rnd_first()},\n\nI've set up a meeting to discuss {random.choice(['the upcoming release timeline','client requirements','technical architecture changes','budget allocations for next quarter'])}.\n\nPlease confirm your attendance.\n\nRegards,\n{rnd_name()}",

        f"Hi {rnd_first()},\n\nCan we push our {random.choice(['1:1','sync','catch-up','review meeting'])} to {random.choice(['Thursday','Friday','next Monday','next week'])} instead? Something came up and I need to {random.choice(['attend a client call','handle an urgent deployment','join the exec meeting','take a personal day'])}.\n\nLet me know what works for you.\n\nThanks,\n{rnd_name()}",
    ]
    return random.choice(templates)


def gen_legit_project():
    """Legitimate project/work update email."""
    templates = [
        f"Hi {rnd_first()},\n\nHere's a quick update on the {random.choice(['mobile app','backend API','dashboard','data pipeline','CI/CD pipeline','authentication module'])} project:\n\n- Completed: {random.choice(['User authentication flow','Database migration','API endpoint testing','UI component library','Payment integration'])}\n- In Progress: {random.choice(['Performance optimization','Security audit','Load testing','Documentation','Code review'])}\n- Blocked: {random.choice(['Waiting for design approval','Third-party API access pending','Need clarification on requirements','Infrastructure provisioning'])}\n\nOverall we're on track for the {rnd_date()} deadline. Let me know if you have any concerns.\n\n{rnd_name()}\n{random.choice(['Tech Lead','Senior Developer','Project Manager','Engineering Manager'])}",

        f"Team,\n\nSprint {random.randint(15,50)} is complete. Here's the summary:\n\n- Stories completed: {random.randint(8,20)}/{random.randint(15,25)}\n- Velocity: {random.randint(30,80)} story points\n- Bugs fixed: {random.randint(3,12)}\n- Carry-over items: {random.randint(0,5)}\n\nRetro notes:\n- What went well: {random.choice(['Good collaboration between frontend and backend teams','Quick turnaround on bug fixes','Clear requirements from product'])}\n- What to improve: {random.choice(['Better estimation on complex stories','More thorough code reviews','Earlier involvement of QA'])}\n\nNext sprint planning is on {random.choice(['Monday','Tuesday'])} at {random.randint(9,11)} AM.\n\n{rnd_name()}\nScrum Master",
    ]
    return random.choice(templates)


def gen_legit_shipping():
    """Legitimate order/shipping confirmation."""
    carrier = random.choice(["FedEx", "UPS", "DHL", "Amazon", "Flipkart", "Blue Dart"])
    templates = [
        f"Order Confirmation\n\nHi {rnd_first()},\n\nThank you for your order! Here are the details:\n\nOrder Number: {rnd_id()}\nItems: {random.randint(1,5)} item(s)\nTotal: {rnd_amount()}\nEstimated Delivery: {rnd_date()}\nShipping via: {carrier}\n\nYou can track your order at: https://www.{carrier.lower().replace(' ','')}.com/track/{rnd_id()}\n\nThank you for shopping with us!\n\n{random.choice(['Customer Service','Order Management'])} Team",

        f"Your package is on its way!\n\nTracking Number: {rnd_id()}\nCarrier: {carrier}\nExpected Delivery: {rnd_date()}\n\nYou'll receive another notification when your package is delivered.\n\nBest,\n{rnd_company()} Fulfillment",
    ]
    return random.choice(templates)


def gen_legit_newsletter():
    """Legitimate newsletter / marketing email."""
    company = rnd_company()
    templates = [
        f"{company} Monthly Newsletter - {random.choice(['January','February','March','April','May','June','July','August','September','October','November','December'])} {random.randint(2024,2026)}\n\nHello {rnd_first()},\n\nHere's what's new this month:\n\n1. {random.choice(['Product Update: New analytics dashboard released','Team Spotlight: Meet our new engineering lead','Industry Report: Q3 market trends analysis','Customer Story: How Company X improved efficiency by 40%'])}\n\n2. {random.choice(['Upcoming Webinar: Best practices for cloud security','New Blog Post: 10 tips for better remote collaboration','Event Announcement: Annual conference registration now open','Partnership News: Strategic alliance with leading cloud provider'])}\n\n3. {random.choice(['Tips & Tricks: Getting the most out of our platform','Community Highlight: Top contributors of the month','Feature Preview: Sneak peek at our upcoming release','Career Opportunities: We are hiring for 5 positions'])}\n\nRead more at: https://www.{company.lower().replace(' ','-')}.com/blog\n\nBest regards,\n{company} Content Team\n\nUnsubscribe: https://www.{company.lower().replace(' ','-')}.com/unsubscribe",
    ]
    return random.choice(templates)


def gen_legit_hr():
    """Legitimate HR / administrative email."""
    company = rnd_company()
    templates = [
        f"Dear Team,\n\nThis is a reminder to complete your mandatory {random.choice(['annual compliance','cybersecurity awareness','workplace safety','data privacy','anti-harassment'])} training by {rnd_date()}.\n\nThe training module is available on our {random.choice(['LMS portal','learning platform','HR system'])} and takes approximately {random.randint(20,90)} minutes to complete.\n\nIf you have already completed it, please disregard this email.\n\nBest regards,\n{rnd_name()}\n{rnd_dept()}, {company}",

        f"Hi everyone,\n\nPlease welcome {rnd_name()} who is joining our {rnd_dept()} team as {random.choice(['Software Engineer','Product Manager','Business Analyst','Data Scientist','UX Designer','DevOps Engineer'])} starting {rnd_date()}.\n\n{rnd_first()} comes to us from {rnd_company()} with {random.randint(3,15)} years of experience in {random.choice(['cloud infrastructure','machine learning','frontend development','enterprise software','cybersecurity'])}.\n\nPlease make them feel welcome!\n\nBest,\n{rnd_name()}\nPeople Operations",

        f"Dear {rnd_first()},\n\nYour leave request for {rnd_date()} to {rnd_date()} has been {random.choice(['approved','approved by your manager'])}.\n\nLeave Type: {random.choice(['Casual Leave','Sick Leave','Vacation','Personal Day','Work From Home'])}\nDuration: {random.randint(1,10)} day(s)\n\nPlease ensure your work is delegated appropriately before your leave begins.\n\nHR Team\n{company}",
    ]
    return random.choice(templates)


def gen_legit_finance():
    """Legitimate financial / billing email."""
    templates = [
        f"Dear Customer,\n\nYour {random.choice(['electricity','water','internet','phone','gas'])} bill for {random.choice(['September','October','November','December'])} {random.randint(2024,2026)} is now available.\n\nAccount Number: {random.randint(100000,999999)}\nAmount Due: {rnd_amount()}\nDue Date: {rnd_date()}\n\nYou can pay through {random.choice(['our website','the mobile app','auto-debit','your bank portal'])}.\n\nThank you,\n{random.choice(['Reliance Jio','Airtel','BSNL','Tata Power','Adani Electricity','BESCOM','AT&T','Comcast'])}",

        f"Monthly Account Statement\n\nDear {rnd_first()},\n\nYour account statement for {random.choice(['September','October','November'])} {random.randint(2024,2026)} is attached.\n\nOpening Balance: {rnd_amount()}\nTotal Credits: {rnd_amount()}\nTotal Debits: {rnd_amount()}\nClosing Balance: {rnd_amount()}\n\nFor any discrepancies, please contact your branch.\n\n{rnd_bank()}\nDigital Banking Division",
    ]
    return random.choice(templates)


def gen_legit_social():
    """Legitimate social/casual email."""
    templates = [
        f"Hey {rnd_first()},\n\nHope you're doing well! Just wanted to check in and see if you're free for {random.choice(['coffee','lunch','dinner','a catch-up call','a walk'])} {random.choice(['this weekend','next week','sometime soon','on Friday'])}.\n\nIt's been a while since we last caught up. Would love to hear how things are going with {random.choice(['the new job','the family','the house','your project','your studies'])}.\n\nLet me know what works!\n\nCheers,\n{rnd_name()}",

        f"Happy {random.choice(['Birthday','Anniversary','Diwali','Christmas','New Year','Eid','Thanksgiving'])}!\n\nWishing you a wonderful {random.choice(['day','celebration','year ahead','festival season'])} filled with {random.choice(['joy and laughter','success and happiness','health and prosperity','love and peace'])}.\n\nBest wishes,\n{rnd_name()} and the {rnd_company()} team",

        f"Hi {rnd_first()},\n\nThanks for the wonderful {random.choice(['dinner','party','presentation','workshop','session'])} {random.choice(['yesterday','last week','last Friday','on Saturday'])}. It was great connecting with everyone.\n\nAs discussed, I'm sharing {random.choice(['the photos','the presentation slides','the notes','the contact list','the recipe'])}. Let me know if you need anything else.\n\nBest,\n{rnd_name()}",
    ]
    return random.choice(templates)


def gen_legit_support():
    """Legitimate customer support email."""
    company = rnd_company()
    ticket = rnd_ticket()
    templates = [
        f"Dear {rnd_first()},\n\nThank you for contacting {company} Support.\n\nYour ticket {ticket} has been received and assigned to our {random.choice(['technical','billing','account','premium'])} support team.\n\nCurrent Status: {random.choice(['Under Review','Assigned to Agent','Awaiting Additional Information'])}\nPriority: {random.choice(['Normal','High','Low'])}\nExpected Response: Within {random.randint(4,48)} hours\n\nYou can check the status of your ticket anytime at our support portal.\n\nBest regards,\n{company} Support Team",

        f"Hi {rnd_first()},\n\nFollowing up on your support ticket {ticket}. We've {random.choice(['resolved the issue','identified the root cause','applied a fix','escalated to our engineering team'])}.\n\nSummary:\n- Issue: {random.choice(['Login timeout error','Payment processing delay','Feature not loading','Account sync issue'])}\n- Resolution: {random.choice(['Server configuration updated','Cache cleared and service restarted','Bug fix deployed in latest release','Account permissions corrected'])}\n\nPlease test and confirm the issue is resolved. If you need further assistance, simply reply to this email.\n\nBest,\n{rnd_name()}\nSupport Engineer, {company}",
    ]
    return random.choice(templates)


def gen_legit_dev():
    """Legitimate developer/technical email."""
    templates = [
        f"PR #{random.randint(100,999)}: {random.choice(['Fix memory leak in connection pool','Add pagination to search API','Update authentication middleware','Refactor database queries','Implement rate limiting'])}\n\nHey {rnd_first()},\n\nI've submitted a pull request for your review. Summary of changes:\n\n- {random.choice(['Fixed N+1 query issue in user endpoint','Added input validation for all API routes','Updated dependency versions','Migrated from REST to GraphQL for the dashboard API'])}\n- {random.choice(['Added unit tests (coverage: 87%)','Updated documentation','Fixed CI pipeline configuration','Optimized Docker image size'])}\n- {random.choice(['Resolved 3 security vulnerabilities flagged by Dependabot','Improved response time by 40%','Added error handling for edge cases'])}\n\nTests passing. No breaking changes.\n\nPlease review when you have a chance.\n\n{rnd_name()}\nSenior Developer",

        f"Hi team,\n\nHeads up: we'll be performing scheduled maintenance on the {random.choice(['production','staging','development'])} environment on {rnd_date()} from {random.randint(1,4)}:{random.choice(['00','30'])} AM to {random.randint(4,7)}:{random.choice(['00','30'])} AM IST.\n\nAffected services:\n- {random.choice(['API Gateway','Database cluster','CDN','Authentication service','Message queue'])}\n- {random.choice(['Search indexing','Email notifications','Analytics pipeline'])}\n\nExpected downtime: {random.randint(15,120)} minutes\n\nNo action required from your end. We'll send a notification when maintenance is complete.\n\n{rnd_name()}\nDevOps Team, {rnd_company()}",
    ]
    return random.choice(templates)


# ============================================================
# DATASET ASSEMBLY
# ============================================================

PHISHING_GENERATORS = [
    (gen_credential_harvest, "credential_harvest", 1400),
    (gen_bec_wire_fraud, "bec_wire_fraud", 1000),
    (gen_invoice_fraud, "invoice_fraud", 800),
    (gen_gift_card_scam, "gift_card_scam", 600),
    (gen_delivery_scam, "delivery_scam", 700),
    (gen_tax_scam, "tax_scam", 600),
    (gen_tech_support_scam, "tech_support_scam", 500),
    (gen_lottery_advance_fee, "lottery_advance_fee", 400),
    (gen_india_specific_scam, "india_specific_scam", 700),
    (gen_sextortion_blackmail, "sextortion_blackmail", 300),
    (gen_job_scam, "job_scam", 400),
    (gen_romance_scam, "romance_scam", 200),
    (gen_malware_attachment, "malware_attachment", 600),
    (gen_crypto_scam, "crypto_scam", 400),
    (gen_healthcare_scam, "healthcare_scam", 300),
]

LEGIT_GENERATORS = [
    (gen_legit_meeting, "meeting", 600),
    (gen_legit_project, "project_update", 500),
    (gen_legit_shipping, "shipping_confirm", 400),
    (gen_legit_newsletter, "newsletter", 400),
    (gen_legit_hr, "hr_admin", 500),
    (gen_legit_finance, "billing_statement", 400),
    (gen_legit_social, "social_casual", 400),
    (gen_legit_support, "customer_support", 400),
    (gen_legit_dev, "developer_technical", 400),
]


def generate_dataset():
    """Generate the complete dataset."""
    dataset = []

    print("[DATAGEN] Generating phishing/malicious samples...")
    for gen_func, category, count in PHISHING_GENERATORS:
        for _ in range(count):
            try:
                text = gen_func()
                dataset.append((text, 1, category))
            except Exception:
                pass
    
    phishing_count = len(dataset)
    print(f"[DATAGEN] Generated {phishing_count} phishing samples across {len(PHISHING_GENERATORS)} categories")

    print("[DATAGEN] Generating legitimate samples...")
    legit_start = len(dataset)
    for gen_func, category, count in LEGIT_GENERATORS:
        for _ in range(count):
            try:
                text = gen_func()
                dataset.append((text, 0, category))
            except Exception:
                pass

    legit_count = len(dataset) - legit_start
    print(f"[DATAGEN] Generated {legit_count} legitimate samples across {len(LEGIT_GENERATORS)} categories")

    # Shuffle
    random.shuffle(dataset)

    print(f"[DATAGEN] Total dataset size: {len(dataset)} samples")
    print(f"[DATAGEN] Class distribution: {phishing_count} phishing ({phishing_count/len(dataset)*100:.1f}%) | {legit_count} legitimate ({legit_count/len(dataset)*100:.1f}%)")

    return dataset


def save_dataset(dataset, output_path):
    """Save dataset to CSV."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['text', 'label', 'category'])
        for text, label, category in dataset:
            # Clean text for CSV: collapse whitespace but preserve structure
            clean_text = ' '.join(text.split())
            writer.writerow([clean_text, label, category])
    print(f"[DATAGEN] Dataset saved to: {output_path}")


if __name__ == "__main__":
    output_dir = os.path.dirname(os.path.abspath(__file__))
    output_path = os.path.join(output_dir, 'data', 'threat_dataset.csv')

    dataset = generate_dataset()
    save_dataset(dataset, output_path)
    print("[DATAGEN] Done.")
