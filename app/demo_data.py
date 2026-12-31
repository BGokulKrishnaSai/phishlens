"""A safe, synthetic inbox that makes the dashboard usable without Gmail."""

from __future__ import annotations

DEMO_EMAILS = [
    {
        "id": "demo-paypal",
        "from_name": "PayPal",
        "from_email": "service@paypal-secure-login.com",
        "subject": "Your account has been limited",
        "minutes_ago": 6,
        "body": (
            "Dear customer,\n\n"
            "We noticed unusual activity on your PayPal account. Your account has been limited "
            "and your funds will be frozen within 24 hours unless you verify your identity.\n\n"
            "Confirm your details now at http://paypal-secure-login.com/verify and provide your "
            "full name, address, and card number.\n\n"
            "Thank you,\nPayPal Security Team"
        ),
    },
    {
        "id": "demo-amazon",
        "from_name": "Amazon",
        "from_email": "shipment-tracking@amazon.com",
        "subject": "Your order has shipped",
        "minutes_ago": 18,
        "body": (
            "Hello,\n\n"
            "Your order #113-7749201 has shipped and is on the way. You can track it at "
            "https://www.amazon.com/orders. No action is needed.\n\n"
            "Thanks for shopping with us."
        ),
    },
    {
        "id": "demo-hr",
        "from_name": "HR Payroll",
        "from_email": "payroll@hr-payroll-verify.com",
        "subject": "Action required: direct deposit failed",
        "minutes_ago": 22,
        "body": (
            "Your direct deposit details failed validation. Log in at "
            "http://payroll-verify-hr.com within 24 hours to avoid a missed paycheck.\n\n"
            "Enter your employee ID, password, and bank account number to continue."
        ),
    },
    {
        "id": "demo-team-sync",
        "from_name": "Priya Shah",
        "from_email": "priya@northstar.studio",
        "subject": "Project sync moved to Thursday",
        "minutes_ago": 38,
        "body": (
            "Hi team,\n\n"
            "The project sync moved to Thursday at 10 AM. Please update your calendars and bring "
            "the Q3 numbers.\n\nThanks,\nPriya"
        ),
    },
    {
        "id": "demo-dhl",
        "from_name": "DHL Express",
        "from_email": "tracking@dhl-redelivery-fee.com",
        "subject": "Parcel held at customs — fee required",
        "minutes_ago": 55,
        "body": (
            "Your parcel is held at customs. Pay the $2.99 clearance fee at "
            "http://dhl-redelivery-fee.com/track to release your package today."
        ),
    },
    {
        "id": "demo-microsoft-phish",
        "from_name": "Microsoft 365",
        "from_email": "security@microsoft-account-verify.com",
        "subject": "Password expires tonight",
        "minutes_ago": 78,
        "body": (
            "Your Microsoft 365 password expires tonight. Sign in at "
            "https://microsoft-account-verify.com to keep your mailbox active. If you do not "
            "confirm your account, it will be deactivated."
        ),
    },
    {
        "id": "demo-chase",
        "from_name": "Chase",
        "from_email": "no.reply@chase.com",
        "subject": "Your monthly statement is ready",
        "minutes_ago": 130,
        "body": (
            "Your monthly statement is ready to view at https://www.chase.com. "
            "No action is needed if you recognize all transactions."
        ),
    },
    {
        "id": "demo-ceo",
        "from_name": "Elena Marsh",
        "from_email": "elena.marsh@company-exec.net",
        "subject": "Quick favor — are you at your desk?",
        "minutes_ago": 155,
        "body": (
            "Hi,\n\n"
            "I am in a meeting and need a favor. Buy five $200 Apple gift cards and send me the "
            "codes. Do not tell anyone, I will reimburse you later.\n\nThanks."
        ),
    },
    {
        "id": "demo-docusign",
        "from_name": "DocuSign",
        "from_email": "docs@docusign-secure-docs.net",
        "subject": "Please review and sign: urgent contract",
        "minutes_ago": 190,
        "body": (
            "A document is waiting for your signature. Review and sign the urgent contract at "
            "http://docusign-secure-docs.net/sign before 5 PM today."
        ),
    },
    {
        "id": "demo-microsoft-legit",
        "from_name": "Microsoft account team",
        "from_email": "account-security-noreply@account.microsoft.com",
        "subject": "Recent sign-in activity",
        "minutes_ago": 245,
        "body": (
            "We noticed a recent sign-in to your Microsoft account. If this was you, no action is "
            "needed. Review activity at https://account.microsoft.com/activity."
        ),
    },
    {
        "id": "demo-it-reset",
        "from_name": "IT Service Desk",
        "from_email": "helpdesk@northstar.studio",
        "subject": "Your password reset request was completed",
        "minutes_ago": 280,
        "body": (
            "Your password reset request was completed. If you did not make this change, "
            "contact the IT service desk at extension 4402."
        ),
    },
    {
        "id": "demo-linkedin",
        "from_name": "LinkedIn",
        "from_email": "security@linkedin-appeal-form.net",
        "subject": "Your account violates our policy",
        "minutes_ago": 320,
        "body": (
            "Your LinkedIn account will be restricted for a policy violation. Appeal immediately "
            "at http://linkedin-appeal-form.net/verify to keep access."
        ),
    },
    {
        "id": "demo-vendor",
        "from_name": "Accounts Payable",
        "from_email": "billing@vendor-update-portal.com",
        "subject": "Updated bank details for invoice 8841",
        "minutes_ago": 375,
        "body": (
            "Hello,\n\n"
            "Please use our new bank details for invoice 8841. Download the updated remittance "
            "form at http://vendor-bank-change.net/form and confirm the account.\n\nRegards,\nAccounts Payable"
        ),
    },
    {
        "id": "demo-lunch",
        "from_name": "Sam Rivera",
        "from_email": "sam@northstar.studio",
        "subject": "Lunch tomorrow?",
        "minutes_ago": 420,
        "body": (
            "Lunch tomorrow at the usual cafe? I can meet at 12:30 if that works for you.\n\nSam"
        ),
    },
    {
        "id": "demo-flight",
        "from_name": "SkyAir",
        "from_email": "trips@skyair.example",
        "subject": "Your flight to Austin is confirmed",
        "minutes_ago": 1560,
        "body": (
            "Your flight to Austin on Friday is confirmed. Boarding starts at 7:10 AM at gate B12.\n\n"
            "View your trip at https://www.skyair.example/trips."
        ),
    },
    {
        "id": "demo-library",
        "from_name": "Riverside Library",
        "from_email": "hello@riversidelibrary.org",
        "subject": "Your book is ready for pickup",
        "minutes_ago": 1740,
        "body": (
            "The library book you requested is ready for pickup at the front desk until Friday. "
            "We hold reserved items for three days."
        ),
    },
]
