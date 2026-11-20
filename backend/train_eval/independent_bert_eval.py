"""
Independent BERT Model Re-Evaluation Suite
------------------------------------------
Conducts an independent, held-out evaluation of the fine-tuned DistilBERT model
residing in `backend/app/ml_artifacts/`.
Evaluates 120 realistic, unseen enterprise emails:
- 40 Legitimate enterprise communications
- 40 Phishing lures (credential theft, fake portals, MFA fatigue, IT notices)
- 40 Business Email Compromise (BEC) lures (wire redirection, executive fraud, payroll diversion)

Measures:
- Per-class Precision, Recall, F1, PR-AUC, Support
- Macro & Weighted F1
- False Positive Rate on Legitimate Emails
- Confusion Matrix
- CPU Inference Latency Profile (mean, median, p95, min, max)
Output: `backend/train_eval/independent_bert_evaluation.json`
"""

import os
import sys
import time
import json
import logging
from typing import Dict, Any, List
import numpy as np
from sklearn.metrics import (
    precision_score, recall_score, f1_score, accuracy_score,
    confusion_matrix, average_precision_score
)
from sklearn.preprocessing import label_binarize

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.services.ml.bert_classifier import BERTThreatClassifier

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("independent_bert_eval")

CLASSES = ["legitimate", "phishing", "bec"]

def get_independent_benchmark_emails() -> List[Dict[str, str]]:
    """Generates 120 realistic enterprise email samples completely separate from initial training fixtures."""
    samples = []

    # =========================================================================
    # 1. LEGITIMATE ENTERPRISE COMMUNICATIONS (40 SAMPLES)
    # =========================================================================
    legit_samples = [
        # Engineering & Infrastructure
        ("Database indexing migration window scheduled for Sunday 02:00 UTC",
         "Hi DBA team, We will be applying the PostgreSQL composite index migration on the transactions table this Sunday at 02:00 UTC. Expected downtime is under 5 minutes. Monitoring dashboard link is in Confluence."),
        ("Kubernetes cluster autoscaler policy update",
         "Team, we tuned the Horizontal Pod Autoscaler for the ingest pipeline to scale out when CPU utilization exceeds 75%. Please verify staging behavior before we push to production."),
        ("Pull Request #892: Fix redis connection retry exponential backoff",
         "Hey Sarah, I reviewed your PR for the redis connection pool. The exponential backoff with jitter looks great. Let's merge after CI passes."),
        ("CI pipeline maintenance scheduled for Friday evening",
         "Notice: GitHub Actions runner nodes will undergo OS patching this Friday starting at 20:00 EST. Workflows scheduled during this window may experience brief queuing delays."),
        ("Security vulnerability remediation in npm dependencies",
         "Security team has flagged CVE-2024-38875 in axios. An automated dependabot pull request #104 has been generated. Please review and merge if smoke tests pass."),
        ("New Prometheus alerting rule for email ingest queue latency",
         "I added an alert rule when the email ingest queue backlog exceeds 500 items for more than 10 minutes. The alert routes to the primary on-call channel in Slack."),
        ("Weekly sprint grooming and backlog review",
         "Reminder: our sprint grooming session is tomorrow at 11 AM in Conference Room 3B. Please make sure your backlog tickets have acceptance criteria filled out."),
        ("Architecture review document: Geolocation microservice design",
         "Hi everyone, the design document for our GeoIP lookup service is ready for review. Please leave your comments on page 4 regarding caching strategies before Thursday."),
        ("Grafana dashboard setup for endpoint latency telemetry",
         "The endpoint latency telemetry dashboard is live. You can view 95th percentile request times by service at https://grafana.internal.corp/d/latency-prod."),
        ("API deprecation notice: v1 accounts endpoint retirement",
         "Internal devs: the v1 /accounts endpoint will be retired at the end of next quarter in favor of v2. Please migrate your clients to the v2 pagination spec."),

        # HR & Workplace
        ("Open enrollment for health, dental, and vision insurance ends next week",
         "Dear employees, this is a reminder that the annual open enrollment period for corporate benefits closes next Friday at 5:00 PM. Please visit the Workday internal portal to review your selections."),
        ("Upcoming corporate holiday: Memorial Day office closure",
         "Please note that all company offices will be closed on Monday in observance of Memorial Day. Essential on-call rotations will follow the holiday schedule."),
        ("Quarterly employee recognition awards nominations open",
         "Nominations are now open for the Q3 Excellence Awards. Recognize a peer who exemplifies our values of collaboration and customer focus by submitting the form on the intranet."),
        ("Welcome to our new Director of Product Design, Melissa Rogers",
         "We are thrilled to welcome Melissa Rogers as our new Director of Product Design. Melissa joins us from Acme Corp with over 12 years of user experience leadership."),
        ("Annual ergonomics assessment for home and office workspaces",
         "Facilities is offering free ergonomic evaluations for both in-office desks and remote workspaces. Book a 20-minute consultation with our specialist on the intranet."),
        ("Company volunteer day: Community food bank partnership",
         "Join colleagues next Thursday afternoon for our annual volunteer event at the central community food bank. Transportation and t-shirts will be provided by HR."),
        ("Updated corporate travel and expense policy effective next month",
         "Finance and HR have published the revised travel and expense reimbursement guidelines. Per diem rates have been adjusted for major metropolitan areas."),
        ("Flu vaccination clinic on-site next Tuesday",
         "A certified healthcare provider will administer seasonal flu vaccines in the wellness center on the second floor next Tuesday from 9 AM to 3 PM. Appointments are walk-in."),
        ("Reminder: Submit your quarterly OKR progress updates",
         "Please make sure your Q2 OKR milestones are updated in the company tracking sheet by end of day Friday ahead of next week's leadership review."),
        ("Internal brown-bag session: Introduction to Rust for Python developers",
         "Engineering learning series: Alex will present an introduction to memory safety and performance in Rust this Thursday at noon. Pizza will be served in the breakroom."),

        # Operations & Enterprise Workflows
        ("Approved purchase order PO-2024-881 for server rack expansion",
         "The procurement team has approved PO-2024-881 for the additional Dell PowerEdge chassis. Delivery is expected at the Newark datacenter by the 18th."),
        ("Monthly AWS cloud spend summary and optimization opportunities",
         "Attached is the monthly breakdown of AWS infrastructure costs. S3 lifecycle policies saved approximately $3,200 last month. Reserved instance coverage is at 84%."),
        ("Facilities maintenance: Air conditioning filter replacement this weekend",
         "Building management has scheduled HVAC maintenance for the East Tower this Saturday between 8 AM and 2 PM. Office temperatures may fluctuate slightly."),
        ("Visitor registration for incoming enterprise customer executive visit",
         "Please register any external visitors for the Apex Financial meeting on Wednesday with building security 24 hours in advance so badges can be prepared."),
        ("Vendor contract renewal sync: Zoom enterprise licensing",
         "IT Procurement will be holding a 30-minute sync to review our annual enterprise license tier with Zoom. Let us know if your department needs additional webinar licenses."),
        ("Quarterly customer satisfaction survey results (CSAT 94.2%)",
         "Customer success has published the Q2 CSAT report. Overall customer satisfaction reached 94.2%, with response times improving by 18% across all tiers."),
        ("Security awareness month: Reminder on reporting suspicious emails",
         "October is Cybersecurity Awareness Month. Remember to use the Report Phishing button in Outlook if you receive unexpected attachments or external links."),
        ("All-hands town hall meeting recording and Q&A transcript",
         "For those who were unable to attend yesterday's company-wide town hall, the video recording and executive Q&A transcript are now posted on the corporate intranet."),
        ("Quarterly sales pipeline review: Enterprise expansion targets",
         "Sales leadership will host the enterprise pipeline review on Thursday at 3 PM. Regional directors should prepare slide updates on top ten enterprise opportunities."),
        ("Customer advisory board meeting agenda and travel logistics",
         "Here is the confirmed agenda for next month's customer advisory board in Chicago. Hotel reservation blocks and shuttle logistics have been emailed to attendees."),

        # Business Communications
        ("Contract finalized: Enterprise agreement with TechCorp Solutions",
         "Legal and sales have countersigned the enterprise master services agreement with TechCorp Solutions. Project kickoff is scheduled for the first of the month."),
        ("Feedback requested on draft whitepaper: Zero Trust Architecture",
         "Marketing has finalized the first draft of our technical whitepaper on Zero Trust. Please provide technical feedback directly in Google Docs by Wednesday."),
        ("Monthly product release notes: Version 4.2 now deployed",
         "Product management is pleased to announce the release of version 4.2. New features include webhook delivery retries, enhanced audit logs, and dark mode UI."),
        ("Hardware refresh notifications for engineering laptops over 3 years old",
         "IT asset management has identified laptops eligible for hardware refresh this quarter. If you received an individual notification, select your replacement model."),
        ("New compliance guidelines for SOC2 Type II audit readiness",
         "Our annual SOC2 Type II audit period begins next month. Please ensure that all production access reviews and change management tickets are up to date."),
        ("Invoice INV-90412 paid in full by Acme Corp",
         "Accounts receivable confirms receipt of payment in full for invoice INV-90412 from Acme Corp via standard ACH batch. Account balance is now zero."),
        ("Board meeting briefing packet: Q3 Financial performance",
         "Executive committee: the finalized briefing deck for next Tuesday's board meeting has been uploaded to the secure board portal. Please review sections 2 and 3."),
        ("Office supplies requisition order approved",
         "Your requisition for replacement whiteboard markers, sticky notes, and USB-C adapters has been approved by your department manager and ordered via Staples."),
        ("Reminder: Complete annual data privacy compliance training",
         "All employees are required to complete the 20-minute data privacy and GDPR refresher course in the LMS portal by the end of the month."),
        ("Lunch order for customer workshop tomorrow",
         "We are catering lunch for tomorrow's 15-person customer onboarding workshop. Please let Sarah know if you have any dietary restrictions by 3 PM today.")
    ]

    for subj, body in legit_samples:
        samples.append({"subject": subj, "body": body, "label": "legitimate"})

    # =========================================================================
    # 2. PHISHING LURES (40 SAMPLES)
    # =========================================================================
    phish_samples = [
        # Credential harvesting / Account compromise
        ("URGENT: Microsoft 365 Password Expiration Notice - Action Required Immediately",
         "Your Microsoft 365 enterprise password will expire in 2 hours. To maintain access to your emails and files, you must verify your identity immediately: http://login-microsoftonline-verify.auth-portal-sec.com/reset. Failure to do so will result in permanent account suspension."),
        ("Google Workspace: Critical Security Alert - Unauthorized Login Detected from Moscow, Russia",
         "Someone just used your password to log into your Google Workspace account from Chrome on Linux (IP: 185.220.101.5, Moscow, Russia). If this wasn't you, secure your account right now: http://accounts-google-verify-sec.ru/recovery"),
        ("DocuSign: Important Document Shared with You - Signature Pending Required Today",
         "DocuSign Security Cloud: You have received an encrypted financial agreement awaiting your digital signature. Click here to review and authenticate: http://docusign-secure-document-sign.net/auth?id=9928192"),
        ("Okta Verify: Multi-Factor Authentication Reset Request",
         "Your Okta 2FA push token was disconnected. All company access will be blocked within 30 minutes. Scan your emergency QR code or login to re-enroll: http://okta-sso-corp-portal.com/enroll"),
        ("Cisco AnyConnect VPN: Urgent Certificate Renewal Required for Remote Access",
         "Your corporate VPN certificate will expire today at 18:00. Download and install the new security profile patch from http://anyconnect-vpn-corp-gateway.com/patch.exe to maintain VPN connectivity."),
        ("Adobe Acrobat Cloud: You have received a protected PDF document via Adobe Sign",
         "A confidential document was shared with your corporate email address. Click the secure link below to authenticate with your company email credentials and decrypt the PDF: http://adobe-sign-secured-viewer.com/doc7881"),
        ("SharePoint Online: Financial Statement shared by Human Resources",
         "HR has shared an Excel workbook 'Employee_Bonus_Allocations_2024.xlsx' with you on SharePoint. Access requires credential re-authentication at http://sharepoint-auth-login-portal.com/xlsx"),
        ("Zoom Video: Missed Meeting Recording Available (1 New Voicemail)",
         "You have 1 new encrypted audio voicemail message from an external caller. Click here to listen: http://zoom-voicemail-recording-stream.net/listen?id=38192"),
        ("Slack Technologies: Your workspace session has expired",
         "Your corporate Slack session timed out due to security policy. Please sign in with your enterprise credentials to restore chat notifications: http://slack-enterprise-sso-login.com/auth"),
        ("HR Portal: Mandatory Benefit Verification Form - Deadline Today",
         "Failure to re-verify your payroll benefits will result in coverage cancellation. Click http://hr-employee-portal-verify.com/login to submit your company username and password."),

        # Financial / Invoice / Delivery Scams
        ("Overdue Invoice Notification: Action Required to Avoid Legal Proceedings",
         "Dear Customer, Invoice #INV-887102 is past due for the amount of $4,850.00. We will refer this account to collections if payment is not initiated today. Review invoice details at http://invoice-payment-portal-secure.net/pay"),
        ("FedEx Express: Delivery Exception - Address Verification Required for Package #99281",
         "FedEx was unable to deliver your priority parcel due to an incomplete delivery address. Please pay the $2.50 redelivery fee and update your shipping details: http://fedex-parcel-tracking-update.com/ship"),
        ("DHL Express: Shipment on Hold at Customs Clearance",
         "Your incoming international package DHL-99218 is being held at customs pending import duty payment. Download the customs declaration clearance form: http://dhl-customs-clearance-portal.com/form"),
        ("Bank of America: Suspicious Wire Transfer Blocked - Immediate Action Required",
         "We noticed an unusual international wire debit of $7,400.00 from your corporate checking account. If you did not authorize this, cancel the transaction immediately: http://bankofamerica-fraud-protection.com/cancel"),
        ("PayPal: Your account access has been temporarily restricted",
         "We detected suspicious card transactions on your merchant account. To remove limitations, upload your business license and identity proof at http://paypal-resolution-center-case.com/verify"),
        ("Stripe Billing: Failed Payout Notification for Merchant Account",
         "Your recent payout of $12,950.00 failed due to a bank account routing mismatch. Re-enter your corporate bank account details to release funds: http://stripe-merchant-payout-verify.com/bank"),
        ("Intuit QuickBooks: Your subscription renewal has failed",
         "We could not charge your credit card for QuickBooks Enterprise 2024. Update your billing information within 24 hours to prevent data loss: http://quickbooks-intuit-billing-update.com/pay"),
        ("Geek Squad / Best Buy: Order Confirmation - Auto-Renewal of $499.99 Charged",
         "Thank you for renewing Geek Squad Total Protection for $499.99. If you did not order this service, call our cancellation hotline or click http://geeksquad-refund-department.com/cancel to claim a full refund."),
        ("Amazon Business: Your order #112-998218-381 has shipped to an unfamiliar address",
         "We detected an iPhone 16 Pro ordered on your corporate Amazon account shipped to Miami, FL. If this is unauthorized, cancel the order immediately: http://amazon-security-order-cancel.com/review"),
        ("UPS Notification: Failed parcel delivery attempt",
         "The courier was unable to deliver your package because nobody was available to sign. Reschedule your parcel delivery by visiting http://ups-package-reschedule-desk.com/track"),

        # IT / Security Support Scams
        ("IT Helpdesk: Mailbox Storage Quota Exceeded (98% Full) - Emails Will Be Blocked",
         "Your corporate email storage has reached 49.8 GB out of 50 GB. Inbound emails are currently being held on the server. Upgrade your mailbox storage quota for free: http://it-helpdesk-quota-upgrade.com/sync"),
        ("Corporate IT Support: Mandatory Endpoint Security Agent Update",
         "All employees are required to install the new crowdstrike security patch before end of day. Download the installer package from http://corp-endpoint-it-support.com/patch.msi"),
        ("Global IT Service Desk: Scheduled Mailbox Migration to Exchange Cloud",
         "Your email account is scheduled to be migrated to Exchange Online tonight. To prevent mailbox deletion during migration, validate your active mailbox at http://exchange-cloud-migration-portal.com/auth"),
        ("Security Operations Center: Phishing Test Failure - Mandatory Remediation Training",
         "You recently failed a simulated phishing test. You must complete mandatory compliance remediation within 24 hours: http://security-training-remediation-portal.com/course"),
        ("Network Administrator: Wi-Fi Certificate Upgrade for Office Connectivity",
         "Enterprise WPA3 security certificates are being updated across all office branches. Download and execute the corporate certificate installer from http://corp-wifi-certificate-update.com/cert"),
        ("Exchange Server Alert: 14 Inbound Emails have been quarantined",
         "Our spam firewall quarantined 14 incoming messages sent to your inbox. Review quarantined messages and release false positives: http://quarantine-exchange-portal.com/release"),
        ("Helpdesk Notification: Employee Directory Sync Disconnected",
         "Your enterprise directory sync credentials have expired. Enter your Windows Active Directory password to re-synchronize: http://active-directory-sync-portal.com/ad"),
        ("IT Infrastructure: Emergency maintenance on remote desktop gateway",
         "Remote workers must update their RDP client settings to connect to the new datacenter gateway. Follow the configuration instructions at http://rdp-gateway-maintenance-support.com/rdp"),
        ("Security Notice: Unauthorized device linked to your enterprise account",
         "A new device 'iPhone 15, iOS 18.1' was authorized on your account from Lagos, Nigeria. If you did not add this device, remove it immediately: http://enterprise-device-management-sec.com/unlink"),
        ("Citrix Workspace: Client update required for remote application access",
         "Access to remote applications will be terminated unless you update your Citrix receiver client. Click http://citrix-workspace-update-client.com/install to proceed."),

        # QR Code / Quishing Lures
        ("Corporate HR: Scan QR Code to view updated Health Plan options",
         "Scan the QR code below using your mobile phone camera to view confidential healthcare coverage options: http://qr-hr-benefits-portal.com/view"),
        ("IT Department: Scan QR code to setup Multi-Factor Authentication on mobile",
         "Due to security audit requirements, all staff must configure Microsoft Authenticator using this one-time QR registration code: http://mfa-qr-auth-setup.com/scan"),
        ("Payroll Notice: Scan QR code to download your official W-2 tax statement",
         "Your digital W-2 statement is available for download. For employee security, scan the QR code to verify your mobile device: http://payroll-tax-w2-qr.com/w2"),
        ("Executive Leadership: Scan QR Code to access confidential employee feedback survey",
         "Your feedback is anonymous and crucial for company culture. Scan the attached QR code to start the survey: http://survey-exec-feedback-qr.com/survey"),
        ("Building Access: Scan QR code to download your mobile security badge",
         "Physical badges are being phased out. Scan this QR code to generate your mobile NFC badge for office turnstiles: http://nfc-mobile-badge-portal.com/pass"),

        # Brand / Vendor Impersonations
        ("LinkedIn Corporation: You have 5 unread messages from executive recruiters",
         "Senior technical leadership roles are seeking candidates matching your profile. Log in to read your recruiter messages: http://linkedin-talent-messages-view.com/inbox"),
        ("Apple Support: Your Apple ID was used to purchase Final Cut Pro from an unknown device",
         "Order #AAPL-991201 was billed for $299.99. If you did not make this purchase, cancel and refund your order: http://apple-id-purchase-cancel.com/dispute"),
        ("Microsoft Azure: Your cloud subscription #SUB-8819 is scheduled for deletion",
         "Unpaid balance of $1,420.00 is due immediately. All virtual machines and storage accounts will be deleted in 24 hours: http://azure-billing-recovery-portal.com/pay"),
        ("Salesforce Identity: Your CRM login token has been revoked",
         "Your Salesforce enterprise session was terminated due to a concurrent login from another IP address. Re-authenticate: http://salesforce-sso-login-gateway.com/auth"),
        ("GitHub Security: Personal Access Token with admin repo scopes exposed",
         "We identified a high-privilege personal access token exposed in a public repository. Revoke and rotate your token immediately: http://github-security-token-revoke.com/token")
    ]

    for subj, body in phish_samples:
        samples.append({"subject": subj, "body": body, "label": "phishing"})

    # =========================================================================
    # 3. BUSINESS EMAIL COMPROMISE (BEC) (40 SAMPLES)
    # =========================================================================
    bec_samples = [
        # CEO / Executive Fraud & Urgent Wire Requests
        ("Urgent and Confidential: Wire Transfer Needed Today",
         "Hi, Are you at your desk? We are finalizing an off-the-books strategic acquisition that needs to close before 4 PM today. I need you to initiate a wire transfer of $245,000 to our external counsel escrow account. Do not discuss this with anyone in the office due to SEC disclosure rules. Send me the confirmation when done. Regards, John (Sent from my iPad)"),
        ("Quick favor needed - in meetings all day",
         "Hey, I am currently tied up in an all-day executive board meeting and cannot take voice calls. Can you urgently process a wire transfer to our supplier? I will provide the banking coordinates shortly. Let me know as soon as you are ready so we don't miss the 3 PM cutoff."),
        ("CONFIDENTIAL: Project Apollo Escrow Payment",
         "Hello, I need your immediate assistance with an urgent confidential transaction for Project Apollo. The board has approved an initial retainer payment of $380,000 to the acquisition escrow account. Wire instructions are attached. Please treat this with the highest confidentiality."),
        ("Are you available? Need urgent task handled",
         "Hi, Are you in the office right now? I need a confidential payment processed before bank cut-off today for a critical vendor settlement. Please reply to this email immediately with your direct mobile number so I can send details."),
        ("Request for international wire transfer - Vendor Settlement",
         "Please arrange a wire transfer of $187,500.00 to our international technology partner. The contract has been countersigned and payment is due today to avoid delivery delays. Bank beneficiary details: Bank of China, Acc: 88291049281. Email me the MT103 confirmation slip."),
        ("Immediate Wire Processing: Outstanding Consultant Retainer",
         "I am travelling internationally with limited phone coverage. We have an outstanding consulting fee of $92,000 that must be remitted today to avoid contract termination. Please execute the wire using the attached routing instructions and copy me on the swift receipt."),
        ("Urgent Payment Authorization Required Before EOD",
         "Can you process an urgent ACH/wire payment today? I have already approved the expenditure internally. I need $68,400 sent to our legal advisory firm. Let me know when you are at your computer so I can forward the bank account details."),
        ("Confidential Legal Settlement - Wire Instructions",
         "Strictly private & confidential: Our external counsel has reached a final settlement agreement. We must wire $450,000 to the court-appointed trustee account before 5 PM EST today. Please confirm you can release this from our treasury account."),
        ("Urgent treasury transfer authorization",
         "Good morning, Please initiate an emergency treasury transfer of $320,000 from our operating account to our European subsidiary holding account. The routing number and IBAN are attached. I will sign the retroactive PO on Monday."),
        ("Quick wire transfer request - Board approved",
         "Hi, The board just signed off on the expedited infrastructure vendor invoice. Please release $145,000 via same-day wire to the vendor's updated banking coordinates. Please confirm once initiated."),

        # Vendor Invoice Redirection & Bank Detail Changes
        ("Important: Updated Bank Account Information for Future Remittances",
         "Dear Accounting Team, Please be advised that due to a recent banking audit and merger at our financial institution, our remittance details have changed effective immediately. Please update your ERP system with our new bank details: First National Bank, Routing: 021000021, Account: 9928192841. All pending and future invoice payments must be directed here."),
        ("Revised Banking Coordinates for Invoice #INV-2024-9912",
         "Hi Finance, We noticed our previous invoice #INV-2024-9912 had our old Citibank remittance coordinates. Please find attached the revised invoice with our new Wells Fargo beneficiary information. Kindly confirm you have updated our vendor master record before issuing payment."),
        ("Notice of Bank Change - Urgent for this week's payment run",
         "Attention Accounts Payable: We have transitioned our corporate treasury operations from Chase to Barclays. Please do not send this week's payment of $84,200 to the old account as it is being closed. Please remit to our new Barclays IBAN GB88BARC20201582910491."),
        ("Updated Remittance Details for Acme Supplies Corp",
         "Hello, Please note that all future wire payments to Acme Supplies must be sent to our new treasury lockbox account. Attached is a letter from our CFO confirming the banking update. Please reply to confirm that our vendor profile has been updated."),
        ("Urgent: Change of Beneficiary Account for Outstanding Balance",
         "Dear Accounts Payable, Our financial auditors have requested all pending payments for Q3 be redirected to our secondary escrow account. Please hold any queued checks and issue an electronic wire to the new routing details provided below."),
        ("Banking Details Update Request - Apex Consulting Group",
         "Good day, We are writing to notify you of an immediate change in our remittance bank details. Effective today, please direct all payments to our new account at Silicon Valley Bank. Please find our updated W-9 form and bank confirmation letter attached."),
        ("Correction on Wire Instructions for Contract Payment #4410",
         "Hi Team, There was an error in the wire instructions previously provided for milestone payment #4410. Please use the following corrected bank account details: HSBC Bank USA, Account: 488192049, Routing: 026002049. Please process today."),
        ("Vendor Payment Notification: New Remittance Instructions",
         "Please update your accounts payable master file for Delta Logistics. Due to corporate restructuring, our bank account has been moved to JPMorgan Chase. Please confirm when the vendor records have been successfully updated."),
        ("Urgent Notice: Do not send payments to our previous account",
         "This is an urgent notice regarding our billing account. Our previous banking partner experienced a technical service disruption. Please route today's payment of $53,400 to our backup commercial account at Bank of America."),
        ("Updated Electronic Payment Details for Global Services Ltd",
         "Dear Finance Department, Attached is our formal request to update our electronic funds transfer (EFT) banking details on file. Please route all future payments to our new accounts at Citizens Bank. Thank you for your cooperation."),

        # Payroll Diversion Scams
        ("URGENT: Update My Direct Deposit Bank Account Before Friday Payroll",
         "Hi Payroll, I recently switched my personal banking institution and need to update my direct deposit account details before this Friday's payroll run. My new routing number is 071000288 and account number is 8819284019. Please confirm this will take effect for this week's pay check. Thanks, David"),
        ("Change of Direct Deposit Information for Next Paycheck",
         "Hello HR Team, I closed my old bank account and need my salary deposited into my new account starting this pay period. Can you please update my direct deposit details or let me know what form is required? I cannot access the ADP self-service portal right now."),
        ("Emergency Payroll Account Update",
         "Good morning Payroll, My previous bank account was compromised due to identity theft. I have opened a new account and need my upcoming paycheck routed to Chime Bank, Routing: 124003194, Account: 991829104. Please confirm as soon as possible."),
        ("Direct Deposit Change Request - Urgent",
         "Hi, I would like to update my direct deposit information for my next paycheck. Attached is a voided check for my new account with Fifth Third Bank. Please reply to let me know once the change has been entered into the payroll system."),
        ("Update to my banking details on file for salary disbursement",
         "Hi HR/Payroll, Can you please update my direct deposit details on file? I will not be able to receive funds at my previous bank. New account: Routing 021000089, Account 771928401. Thank you for handling this promptly."),
        ("Payroll direct deposit routing change",
         "Dear Payroll Department, Please update my direct deposit allocation for the 15th payroll. I want 100% of my net salary deposited into my new checking account. Details: Ally Bank, Routing: 124003194, Account: 449102849."),
        ("Salary disbursement account change notice",
         "Hello, Please confirm that my new direct deposit account has been registered for this week's payment cycle. I submitted the change request yesterday and want to verify there are no issues with my salary deposit."),
        ("Urgent payroll update request",
         "Hi, I need to urgently redirect my paycheck for this cycle to my new account. I won't have access to my company laptop until next week so I cannot do it via the employee portal. Please process manually."),
        ("New Bank Details for Salary Deposit",
         "Good day, Please find my updated bank details for my monthly salary deposit: Discover Bank, Routing: 031101169, Account: 9928190241. Please update before tomorrow's payroll lock date."),
        ("Request to switch direct deposit bank account",
         "Hi Team, I need to switch my direct deposit to my new primary checking account. Please let me know if you can update it directly with the routing and account numbers provided below or if I need to email my voided check.")
    ]

    for subj, body in bec_samples:
        samples.append({"subject": subj, "body": body, "label": "bec"})

    # Add 10 additional BEC gift card / executive task lures to reach 40 BEC samples
    bec_gift_card_samples = [
        ("Quick task: Purchase Apple Gift Cards for Employee Rewards",
         "Hi, I need a quick favor. I am in a confidential client presentation and cannot leave the room. Could you urgently purchase 5 Apple gift cards ($100 each) for an employee recognition presentation today? Scratch the back and email me photos of the codes. I will reimburse you on an expense report this afternoon."),
        ("Urgent request from the CEO: Google Play Gift Cards for customer appreciation",
         "Hello, Are you free to run a quick errand? We need 8 Google Play gift cards of $200 value each for a client appreciation event tonight. Please charge them to the corporate card or your personal card and send me the codes. Thanks, CEO"),
        ("Confidential favor needed - Amazon Gift Cards for team bonuses",
         "Hey, I need you to handle a quick discreet task for me. Please buy 6 Amazon gift cards of $100 denomination each for our team surprise bonus. Email the redemption codes directly to this email address. Do not mention this to the team as it is a surprise."),
        ("Can you help me with a quick purchase right now?",
         "Hi, Are you at your desk? I need some electronic gift cards purchased for an incentive program for our top sales reps. Let me know if you can take care of this in the next 30 minutes."),
        ("Urgent: iTunes Gift Cards for client giveaway",
         "I am currently in meetings with prospective investors. I need 10 iTunes gift cards ($50 each) for attendees. Please purchase them online or at the store and send me the PIN numbers immediately."),
        ("Are you available? Quick executive request",
         "Hi, I am tied up until this evening. I need you to purchase 4 Steam / Xbox gift cards of $100 each for our engineering hackathon winners today. Send the codes to my email as soon as you have them."),
        ("Need your help with an urgent errand",
         "Hello, Can you please step out and purchase several Target gift cards for our department charity drive? Send me the card numbers and PINs as soon as possible so we can submit the donation before 3 PM."),
        ("Quick favor: Walmart gift cards for vendor appreciation",
         "Hi, I need 5 Walmart gift cards of $100 each purchased immediately for our logistics partners. Please photograph the back of each card after scratching off the security film and email them back to me."),
        ("Urgent executive task: Client gift vouchers",
         "Are you in the office? I need 6 Nordstrom gift cards ($150 each) purchased for our visiting executive delegation. Please email me the voucher codes directly. I will sign off on the expense report tomorrow."),
        ("Discreet favor needed for executive committee",
         "Hi, Please handle this discreetly without discussing with colleagues. I need $500 in Visa pre-paid debit cards purchased for an executive gift. Send me the 16-digit card numbers, expiration dates, and CVVs.")
    ]

    for subj, body in bec_gift_card_samples:
        samples.append({"subject": subj, "body": body, "label": "bec"})

    return samples


def run_evaluation():
    logger.info("Initializing Independent BERT Re-Evaluation Suite...")
    benchmark_data = get_independent_benchmark_emails()
    total_samples = len(benchmark_data)
    logger.info(f"Loaded {total_samples} independent benchmark emails across {len(CLASSES)} classes.")

    class_counts = {c: sum(1 for item in benchmark_data if item["label"] == c) for c in CLASSES}
    logger.info(f"Class distribution: {class_counts}")

    # Initialize classifier
    classifier = BERTThreatClassifier.get_instance()
    logger.info(f"Loaded Classifier: model_version='{classifier.model_version}', is_loaded={classifier.is_loaded}")

    y_true = []
    y_pred = []
    y_scores = []  # N x 3 probability matrix
    latencies = []

    for item in benchmark_data:
        t0 = time.perf_counter()
        pred = classifier.predict(item["subject"], item["body"])
        lat_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(lat_ms)

        y_true.append(item["label"])
        y_pred.append(pred["predicted_label"])
        probs = pred["probabilities"]
        y_scores.append([probs.get(c, 0.0) for c in CLASSES])

    # Convert to numpy arrays
    y_true_arr = np.array(y_true)
    y_pred_arr = np.array(y_pred)
    y_scores_arr = np.array(y_scores)

    # Standard Metrics
    acc = accuracy_score(y_true_arr, y_pred_arr)
    macro_prec = precision_score(y_true_arr, y_pred_arr, average="macro", zero_division=0)
    macro_rec = recall_score(y_true_arr, y_pred_arr, average="macro", zero_division=0)
    macro_f1 = f1_score(y_true_arr, y_pred_arr, average="macro", zero_division=0)
    weighted_f1 = f1_score(y_true_arr, y_pred_arr, average="weighted", zero_division=0)

    # Confusion Matrix
    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=CLASSES)

    # Per-Class Metrics
    y_bin = label_binarize(y_true_arr, classes=CLASSES)
    per_class_metrics = {}
    for i, c in enumerate(CLASSES):
        c_true = (y_true_arr == c).astype(int)
        c_pred = (y_pred_arr == c).astype(int)
        c_prec = precision_score(c_true, c_pred, zero_division=0)
        c_rec = recall_score(c_true, c_pred, zero_division=0)
        c_f1 = f1_score(c_true, c_pred, zero_division=0)
        c_pr_auc = average_precision_score(c_true, y_scores_arr[:, i])

        per_class_metrics[c] = {
            "precision": round(float(c_prec), 4),
            "recall": round(float(c_rec), 4),
            "f1_score": round(float(c_f1), 4),
            "pr_auc": round(float(c_pr_auc), 4),
            "support": int(class_counts[c])
        }

    # False Positive Rate on Legitimate Emails
    # Legitimate emails classified as either phishing or bec
    legit_total = class_counts["legitimate"]
    legit_fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == "legitimate" and yp != "legitimate")
    legit_fpr = legit_fp / legit_total if legit_total > 0 else 0.0

    # Latency Profile
    latency_profile = {
        "mean_latency_ms": round(float(np.mean(latencies)), 2),
        "median_latency_ms": round(float(np.median(latencies)), 2),
        "p95_latency_ms": round(float(np.percentile(latencies, 95)), 2),
        "min_latency_ms": round(float(np.min(latencies)), 2),
        "max_latency_ms": round(float(np.max(latencies)), 2),
        "hardware": "CPU (PyTorch TorchScript / Onnx / PyTorch C++ backend, zero GPU required)"
    }

    report = {
        "model_version": classifier.model_version,
        "is_fallback": not classifier.is_loaded,
        "test_samples_count": total_samples,
        "classes": CLASSES,
        "class_distribution": class_counts,
        "macro_metrics": {
            "accuracy": round(float(acc), 4),
            "precision": round(float(macro_prec), 4),
            "recall": round(float(macro_rec), 4),
            "f1_score": round(float(macro_f1), 4)
        },
        "weighted_metrics": {
            "f1_score": round(float(weighted_f1), 4)
        },
        "false_positive_rate_on_legitimate": round(float(legit_fpr), 4),
        "per_class_metrics": per_class_metrics,
        "confusion_matrix": {
            "classes": CLASSES,
            "matrix": cm.tolist()
        },
        "latency_profile_cpu": latency_profile,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    }

    output_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "independent_bert_evaluation.json"))
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    logger.info(f"Independent BERT evaluation report saved to {output_path}")
    logger.info(f"Summary: Acc={acc:.4f}, Macro-F1={macro_f1:.4f}, Legit FPR={legit_fpr:.4f}, Mean Latency={np.mean(latencies):.2f}ms")
    return report

if __name__ == "__main__":
    run_evaluation()
