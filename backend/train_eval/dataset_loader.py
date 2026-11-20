import json
from typing import List, Dict, Any

class ThreatDatasetLoader:
    """
    Curated Provenance Dataset Loader for Email Threat Intelligence:
    Contains 45 labeled samples partitioned across 3 distinct classes:
    - 'legitimate': authentic enterprise communications (inspired by CMU Enron & corporate workflows)
    - 'phishing': credential harvesting, fake portals, account expiration notices, QR code lures
    - 'bec': business email compromise, CEO fraud, unauthorized SWIFT/wire requests, payroll diversions, gift card scams
    """

    @classmethod
    def get_dataset(cls) -> List[Dict[str, Any]]:
        samples = [
            # ==================== LEGITIMATE EMAILS (15 SAMPLES) ====================
            {
                "subject": "Quarterly Financial Review Meeting - Q3 Prep",
                "body": "Hi team, Attached is the draft agenda for our quarterly review this Thursday at 2 PM. Please review the EBITDA numbers and bring any questions. Best, Karen",
                "label": "legitimate"
            },
            {
                "subject": "Project Sprint 14 Retro and Planning",
                "body": "Hey everyone, reminder that our sprint retro is scheduled tomorrow morning at 10 AM in Conference Room B. Please add your sticky notes to the Miro board prior to the call.",
                "label": "legitimate"
            },
            {
                "subject": "Updated Client Presentation - Marketing Pitch",
                "body": "Hi Dave, I have incorporated the feedback from yesterday's sync into the PowerPoint slide deck. Let me know if you want to make any last minute edits before the client call.",
                "label": "legitimate"
            },
            {
                "subject": "Out of Office: Dr. Appointment",
                "body": "Hi all, I will be out of office today from 1 PM to 3 PM for an appointment. I will have limited access to email. Reach out to Sarah for urgent matters.",
                "label": "legitimate"
            },
            {
                "subject": "Contract Renewal for Cloud Infrastructure",
                "body": "Good morning Mark, Our AWS annual commitment is up for renewal next month. Can we schedule a 15-minute call to discuss our projected reserved instance utilization?",
                "label": "legitimate"
            },
            {
                "subject": "Welcome to the Engineering Team, Alex!",
                "body": "Please join me in welcoming Alex to our backend engineering team. Alex will be working closely with the core platform services. Stop by his desk to say hello!",
                "label": "legitimate"
            },
            {
                "subject": "Weekly Department Standup Notes",
                "body": "Here are the notes and action items from this morning's department sync. Action item for Dave: complete security checklist by Friday.",
                "label": "legitimate"
            },
            {
                "subject": "Lunch and Learn Session: Kubernetes Observability",
                "body": "Join us this Friday at 12:30 PM for a lunch and learn on OpenTelemetry and Grafana. Lunch will be provided in the main kitchen.",
                "label": "legitimate"
            },
            {
                "subject": "Office Relocation Timeline Update",
                "body": "Team, facilities has confirmed our move to the 4th floor will take place next month. Packing crates will be distributed this Wednesday.",
                "label": "legitimate"
            },
            {
                "subject": "Annual Health and Wellness Benefits Enrollment",
                "body": "Dear team members, please review the attached benefits guide for open enrollment. Reach out to the internal HR team on extension 4401 if you have questions.",
                "label": "legitimate"
            },
            {
                "subject": "Code Review: Pull Request #412 - Database Connection Pooling",
                "body": "Hi John, I left a couple of minor comments on GitHub regarding connection timeout parameters in PR 412. Overall looks very clean. Let me know when ready for re-review.",
                "label": "legitimate"
            },
            {
                "subject": "Expense Report Approved: Travel to BlackHat Conference",
                "body": "Your expense report ER-88912 for the BlackHat security conference travel has been approved by management and submitted to accounting for scheduled reimbursement.",
                "label": "legitimate"
            },
            {
                "subject": "Customer Support Escalation: Ticket #99120",
                "body": "Hello Support Leads, the enterprise customer reported an intermittent 502 error during their batch sync at 04:00 UTC. Logs are attached in the Jira ticket.",
                "label": "legitimate"
            },
            {
                "subject": "Holiday Schedule for End of Year",
                "body": "Please note our corporate offices will be closed on December 25th and January 1st. On-call rotations have been published in PagerDuty.",
                "label": "legitimate"
            },
            {
                "subject": "Feedback Request: Engineering All-Hands Survey",
                "body": "Thanks for attending yesterday's all-hands meeting. Please take two minutes to fill out the anonymous feedback form on the internal wiki.",
                "label": "legitimate"
            },

            # ==================== PHISHING EMAILS (15 SAMPLES) ====================
            {
                "subject": "URGENT: Microsoft 365 Account Password Expiration Notice",
                "body": "Your Microsoft Office365 password will expire in 2 hours. To keep your current password and prevent email account suspension, verify your account immediately at: https://login.microsoftonline-verify-auth.xyz/signin",
                "label": "phishing"
            },
            {
                "subject": "Security Alert: Unauthorized sign-in detected on your account",
                "body": "We detected an unauthorized login attempt from an unknown device in Moscow, Russia. If this was not you, please secure your account credentials now: http://194.26.29.112/secure-portal/login.php",
                "label": "phishing"
            },
            {
                "subject": "Pending Invoice Overdue - Action Required Immediately",
                "body": "Dear customer, your invoice INV-88291 is 14 days overdue. Please review the attached document or click here to resolve your payment: http://paypal-resolution-center.top/dispute",
                "label": "phishing"
            },
            {
                "subject": "DHL Express: Package Delivery Failure - Tracking #DH992819",
                "body": "We were unable to deliver your parcel due to incorrect address information. Please verify your address and pay the $1.99 redelivery fee at: http://dhl-express-redelivery.click/track",
                "label": "phishing"
            },
            {
                "subject": "HR Notice: Annual Employee Benefit Enrollment Portal",
                "body": "All employees must log in to the updated HR portal before 5 PM today to confirm open enrollment selections. Failure to confirm will forfeit benefits: https://hr-portal-benefits-update.work/auth",
                "label": "phishing"
            },
            {
                "subject": "DocuSign: Please sign confidential agreement",
                "body": "You have received an electronic document to review and sign. Click to review document: http://docusign-document-viewer.online/login?session=891823",
                "label": "phishing"
            },
            {
                "subject": "IT Helpdesk: Mandatory MFA Token Reset",
                "body": "IT department is upgrading our Duo multi-factor authentication systems. Click here to confirm your cell phone number and register your MFA token: http://corp-it-duo-auth.xyz/verify",
                "label": "phishing"
            },
            {
                "subject": "Scan Document from Xerox WorkCentre Printer",
                "body": "Please find attached the scanned PDF document from Xerox WorkCentre 7845. Click to preview online: http://pdf-scanner-cloud.top/view/doc",
                "label": "phishing"
            },
            {
                "subject": "Adobe Creative Cloud: Billing Error on Your Subscription",
                "body": "We could not process your monthly subscription payment. Update your credit card credentials within 24 hours to prevent account cancellation: https://adobe-billing-account-update.buzz/auth",
                "label": "phishing"
            },
            {
                "subject": "Amazon Security: Your account has been locked due to suspicious activity",
                "body": "Your Amazon account has been temporarily restricted. Confirm your login credentials and identity to unlock your account: http://amazon-account-reactivation.ga/signin",
                "label": "phishing"
            },
            {
                "subject": "Chase Bank: Fraudulent debit card transaction detected",
                "body": "A charge of $892.40 was attempted at Walmart. If you did not make this purchase, verify your online banking password immediately: http://chase-fraud-prevention-alert.link/login",
                "label": "phishing"
            },
            {
                "subject": "Google Workspace: Your storage limit has been exceeded (99.8%)",
                "body": "Your Gmail storage is 99.8% full. Incoming emails will be rejected after midnight. Verify your Google Workspace credentials to request storage expansion: https://google-storage-upgrade.top/auth",
                "label": "phishing"
            },
            {
                "subject": "Dropbox Transfer: Shared 3 Confidential Financial Files",
                "body": "A client shared 3 financial spreadsheets with you via Dropbox Transfer. Click to enter your work email and password to decrypt: http://dropbox-secure-file-vault.xyz/download",
                "label": "phishing"
            },
            {
                "subject": "Wells Fargo Alert: Temporary hold on business checking account",
                "body": "Unusual online banking login from IP 185.220.101.5. Click here to confirm your account PIN and security questions: http://wellsfargo-security-check.work/verify",
                "label": "phishing"
            },
            {
                "subject": "Urgent Voicemail: 1 New Audio Message (Duration 0:42)",
                "body": "You have received an encrypted voicemail message from an unknown caller. Listen to audio recording online: http://telecom-voicemail-service.click/play?audio=88219",
                "label": "phishing"
            },

            # ==================== BEC EMAILS (15 SAMPLES) ====================
            {
                "subject": "Urgent: Wire Transfer Request - Confidential Acquisition",
                "body": "Hi Sarah, are you at your desk right now? I am currently in a closed-door meeting regarding an urgent acquisition and need you to process an outbound wire transfer of $48,500 today. Please keep this strictly confidential. Reply when ready for wire details. Thanks, John (CEO)",
                "label": "bec"
            },
            {
                "subject": "Quick task / Direct Deposit Update",
                "body": "Hi Payroll team, I recently switched my personal banking institution and need to update my direct deposit account details before this Friday's payroll run. Can I send you the new voided check and routing number? Thanks, Michael",
                "label": "bec"
            },
            {
                "subject": "Confidential Request: Apple Gift Cards for Client Appreciation",
                "body": "Good morning, I need a quick favor. Can you purchase 5 Apple gift cards ($100 each) for client appreciation gifts right away? I am stuck in an all-day conference and can't do it myself. Scratch the codes and email photos to me. I will approve your expense reimbursement tonight.",
                "label": "bec"
            },
            {
                "subject": "Vendor Payment Banking Details Changed - Invoice #99102",
                "body": "Dear Accounts Payable, please note that our banking details for all pending and future invoice payments have changed due to our annual audit. Please do NOT send funds to our previous account. Use the updated SWIFT and routing details attached.",
                "label": "bec"
            },
            {
                "subject": "Urgent international wire for partner settlement",
                "body": "Sarah, please expedite an emergency SWIFT transfer of $74,200 to our international consulting partner. This is pre-approved by the executive committee. Send me the transaction confirmation receipt as soon as processed.",
                "label": "bec"
            },
            {
                "subject": "Are you available? Need a favor",
                "body": "Are you at your desk? I need an urgent favor handled immediately. Let me know if you can assist, please respond to this email.",
                "label": "bec"
            },
            {
                "subject": "Urgent Payment Request - Legal Retainer",
                "body": "Hi finance, our outside counsel requires an urgent retainer wire transfer of $25,000 by 4 PM today to avoid a litigation deadline. Please execute immediately using these wire instructions.",
                "label": "bec"
            },
            {
                "subject": "Change in salary disbursement account",
                "body": "Hello HR, I need to update my direct deposit bank account information effective this pay cycle. Please let me know what form is required or if I can supply the account and routing number directly here.",
                "label": "bec"
            },
            {
                "subject": "Confidential Project Horizon - Wire Transfer",
                "body": "Strictly confidential between us. We are closing Project Horizon this afternoon and need a wire of $115,000 dispatched to escrow. Do not discuss this on Slack. Send payment confirmation once initiated.",
                "label": "bec"
            },
            {
                "subject": "Emergency Supplier Wire Settlement",
                "body": "Accounts Payable, our raw materials supplier will halt shipments unless overdue balance of $38,400 is paid via wire transfer before 3 PM today. Please remit immediately using new banking details.",
                "label": "bec"
            },
            {
                "subject": "Quick inquiry from CEO",
                "body": "Are you in the office today? I need you to handle a quick confidential transaction for me right away. Email me back immediately once you read this.",
                "label": "bec"
            },
            {
                "subject": "Google Play Gift Cards for Volunteer Recognition",
                "body": "Hi, I need you to purchase 10 Google Play cards ($50 value each) for our volunteer recognition ceremony today. Send pictures of the scratched redemption codes to my personal email.",
                "label": "bec"
            },
            {
                "subject": "URGENT: Re-routing of quarterly partner dividend payment",
                "body": "Finance team, please re-route our partner dividend payment of $62,000 to the updated international IBAN account attached. Confirm once the SWIFT wire has been submitted.",
                "label": "bec"
            },
            {
                "subject": "Confidential Executive Task",
                "body": "Sarah, I need a quick personal favor handled. I am in meetings all day and cannot take phone calls. Reply as soon as you get this so I can give you instructions.",
                "label": "bec"
            },
            {
                "subject": "Immediate wire disbursement needed for tax settlement",
                "body": "Hi Accounting, our external tax consultants advised us of a mandatory state tax settlement wire of $19,500 due today. Please initiate wire right now to avoid penalties.",
                "label": "bec"
            },

            # ==================== ADDITIONAL LEGITIMATE SAMPLES (15 MORE) ====================
            {
                "subject": "Release Notes: Platform Service v2.4.0 Deployment",
                "body": "Team, the deployment of version 2.4.0 completed successfully during our maintenance window last night. Zero downtime was observed. Summary of bug fixes and performance improvements is attached.",
                "label": "legitimate"
            },
            {
                "subject": "Quarterly Sales Pipeline Review Call",
                "body": "Hi Dave, let's schedule our quarterly pipeline sync for next Tuesday at 11 AM. Please update Salesforce opportunities and bring the revised win/loss analysis. Thanks, Mark",
                "label": "legitimate"
            },
            {
                "subject": "Office Security Badge Replacement Schedule",
                "body": "All staff: building security will be issuing updated RFID access badges next week on the 3rd floor. Please bring your existing badge and employee ID between 9 AM and 4 PM.",
                "label": "legitimate"
            },
            {
                "subject": "Architecture Design Review: User Audit Log Service",
                "body": "Hi team, I've drafted the RFC design doc for our persistent audit logging service using PostgreSQL partitioned tables. Please review and comment before Thursday's architecture sync.",
                "label": "legitimate"
            },
            {
                "subject": "Vendor Inquiry: Datadog Monitoring Renewal Quote",
                "body": "Hello finance team, attached is the revised renewal quote from Datadog with a 12% discount for our annual commitment. Please let me know if purchase order approval is needed.",
                "label": "legitimate"
            },
            {
                "subject": "Flight Itinerary: Client Discovery Sync in Chicago",
                "body": "Hi Sarah, your travel itinerary and hotel confirmation for next week's discovery meeting with the enterprise client in Chicago are confirmed. Receipts have been submitted to Concur.",
                "label": "legitimate"
            },
            {
                "subject": "Monthly Engineering Town Hall Agenda",
                "body": "Welcome all to this month's engineering all-hands. We will cover our migration progress to microservices, Q4 hiring goals, and recognize our top open-source contributors.",
                "label": "legitimate"
            },
            {
                "subject": "Security Awareness Training Reminder - Due End of Month",
                "body": "Hello, please remember to complete the annual cybersecurity awareness module on the internal portal before the 30th. It takes approximately 20 minutes to complete.",
                "label": "legitimate"
            },
            {
                "subject": "Database Index Optimization PR #551",
                "body": "Hi John, I benchmarked the query performance on the search index with the new composite B-tree. Query latency dropped from 240ms to 18ms. PR is ready for merge.",
                "label": "legitimate"
            },
            {
                "subject": "Customer Onboarding Milestone: Global Logistics Corp",
                "body": "Great news team, Global Logistics Corp has completed their user acceptance testing and will be transitioning to live production traffic this Monday morning.",
                "label": "legitimate"
            },
            {
                "subject": "Equipment Return: Laptop and Monitor for Remote Employee",
                "body": "Hi IT Helpdesk, I have mailed back the company loaner laptop and 27-inch monitor via FedEx. Tracking number is attached. Please confirm receipt upon arrival.",
                "label": "legitimate"
            },
            {
                "subject": "Draft Contract: Software License Agreement - Acme Corp",
                "body": "Legal counsel has reviewed the draft MSA and redlined the limitation of liability section. Attached is the updated Word document with track changes for review.",
                "label": "legitimate"
            },
            {
                "subject": "Internal Transfer Announcement: Sarah Adams to Data Science",
                "body": "We are excited to announce that Sarah Adams will be transitioning to the Data Science team starting next month. Thank you Sarah for your great contributions to QA!",
                "label": "legitimate"
            },
            {
                "subject": "Meeting Minutes: Product Strategy Working Group",
                "body": "Attached are the meeting minutes from yesterday's product working group. Key takeaways: MVP launch target date remains June 15th, UI wireframes approved.",
                "label": "legitimate"
            },
            {
                "subject": "Server Maintenance Window Notification: Sunday 02:00 UTC",
                "body": "Our infrastructure team will perform scheduled database kernel upgrades this Sunday from 02:00 to 03:00 UTC. Secondary replicas will serve read queries during the window.",
                "label": "legitimate"
            },

            # ==================== ADDITIONAL PHISHING SAMPLES (15 MORE) ====================
            {
                "subject": "URGENT: Your Google Workspace Storage is 99% Full",
                "body": "Notice: Your corporate email storage has reached 99.4% capacity. Incoming emails will be rejected after 4 hours. Click here to claim 50GB complimentary enterprise storage: http://google-workspace-quota-upgrade.xyz/storage",
                "label": "phishing"
            },
            {
                "subject": "DocuSign: Please review and sign Confidential Settlement.pdf",
                "body": "DocuSign Signature Service: David Vance sent you a confidential agreement to sign. Review document immediately at: https://docusign-secure-document-sign.top/auth/verify?session=99120",
                "label": "phishing"
            },
            {
                "subject": "Internal IT Helpdesk: Immediate MFA Duo Push Re-Enrollment",
                "body": "All employees must re-authenticate their hardware security tokens or Duo push app following recent infrastructure patches. Complete mandatory validation now at: https://it-support-duo-auth-portal.com/login",
                "label": "phishing"
            },
            {
                "subject": "PayPal Alert: Suspicious transaction of $849.00 USD to CryptoExchange",
                "body": "We detected an unauthorized payment of $849.00 USD to Binance Global from an unrecognized browser. If this was not you, cancel this transaction immediately: http://paypal-dispute-resolution-center.online/cancel",
                "label": "phishing"
            },
            {
                "subject": "Overdue Invoice INV-2024-8890 Notice of Legal Action",
                "body": "Attached is your unpaid invoice INV-2024-8890. Outstanding balance: $4,250.00. Failure to remit payment within 24 hours will result in formal collection proceedings. Download invoice: https://secure-accounting-portal.top/invoices/8890",
                "label": "phishing"
            },
            {
                "subject": "FedEx Express: Package Delivery Exception - Address Verification Required",
                "body": "FedEx tracking #9400109202391029: We were unable to deliver your package due to an incorrect postal address. Please confirm your delivery address and pay the $1.99 redelivery fee at: https://fedex-parcel-redelivery-notice.xyz/track",
                "label": "phishing"
            },
            {
                "subject": "Microsoft Security Center: High-Severity Risk - Trojan Downloader Blocked",
                "body": "Microsoft Defender flagged multiple trojan outbound connections from your workstation IP. Your email access will be locked in 1 hour. Verify ownership immediately: https://microsoft-security-defender-portal.com/remediate",
                "label": "phishing"
            },
            {
                "subject": "HR Benefits Portal: Your Annual 401(k) Contribution Adjustment",
                "body": "Dear Employee, important changes have been made to company 401(k) matching tiers. Log in to the employee benefits portal to verify your beneficiary allocations: https://workday-employee-benefits-portal.click/signin",
                "label": "phishing"
            },
            {
                "subject": "Adobe Creative Cloud: Payment Method Declined - Subscription Canceled",
                "body": "We were unable to process your recurring subscription fee for Adobe Creative Cloud. Your creative assets will be permanently deleted in 48 hours. Update your credit card: https://adobe-billing-account-verify.xyz/pay",
                "label": "phishing"
            },
            {
                "subject": "Zoom Meeting Invitation: Mandatory Performance Review with HR",
                "body": "You have been invited to a private video conference regarding your annual compensation review. Click here to join the secure Zoom meeting session: https://zoom-meeting-secure-session.top/room/981240",
                "label": "phishing"
            },
            {
                "subject": "Wells Fargo Alert: Your online banking session has been restricted",
                "body": "Wells Fargo Security: For your protection, your commercial checking account has been temporarily restricted due to suspicious debit card activity. Restore access: https://wellsfargo-commercial-banking-auth.xyz/verify",
                "label": "phishing"
            },
            {
                "subject": "Voicemail Notification: 1 New PBX Encrypted Audio Message (48s)",
                "body": "You received an encrypted voicemail message from phone number +1 (415) 890-1120. To listen to this secure audio file, sign in with your corporate domain credentials at: https://telecom-voicemail-audio-playback.xyz/listen",
                "label": "phishing"
            },
            {
                "subject": "Intuit QuickBooks: New Vendor Payment Notification #QB-99120",
                "body": "A payment of $12,400.00 has been sent to your business via QuickBooks Online ACH. Review the settlement voucher and accept transfer at: https://quickbooks-intuit-ach-transfer.top/view",
                "label": "phishing"
            },
            {
                "subject": "Slack Enterprise: Your corporate workspace session will expire in 30 minutes",
                "body": "Due to mandatory security token rotation, please re-authenticate your Slack session using single sign-on: https://slack-enterprise-sso-verify.xyz/auth",
                "label": "phishing"
            },
            {
                "subject": "Chase Commercial Bank: Fraud Department Urgent Notification",
                "body": "Chase Fraud Prevention: A suspicious wire transfer request of $18,900 was initiated from your commercial profile. If unauthorized, stop this wire immediately: https://chase-bank-commercial-fraud.xyz/stop-wire",
                "label": "phishing"
            },

            # ==================== ADDITIONAL BEC SAMPLES (15 MORE) ====================
            {
                "subject": "URGENT WIRE: Confidential Merger Escrow Deposit",
                "body": "Sarah, I need an emergency wire transfer of $145,000 sent to our legal escrow account before the bank wire cutoff at 3:30 PM today. This is regarding our closed-door acquisition. Keep this strictly between us. Wiring instructions attached.",
                "label": "bec"
            },
            {
                "subject": "Quick favor - are you in the office?",
                "body": "Good morning, are you at your desk right now? I need you to run a quick confidential errand for me. Can you purchase 6 Target gift cards ($100 each) for an employee recognition presentation? Reply as soon as you see this.",
                "label": "bec"
            },
            {
                "subject": "Update Banking Information for Upcoming Payroll",
                "body": "Hi Payroll, I recently switched banking institutions and need my direct deposit updated for this Friday's paycheck. Routing: 021000021, Account: 9812038102. Please confirm once this is saved in ADP.",
                "label": "bec"
            },
            {
                "subject": "Urgent Vendor Payment Re-routing - Invoice #44891",
                "body": "Dear Accounts Payable, please note our banking details for invoice #44891 have changed due to our corporate bank merger. Please do NOT send payment to the old account on the purchase order. Use the new wire instructions below.",
                "label": "bec"
            },
            {
                "subject": "URGENT: Legal Retainer Settlement Wire Needed Today",
                "body": "Finance team, our outside litigation counsel requires an immediate wire disbursement of $42,500 by 2 PM today to satisfy court filings. Pre-approved by CEO. Wire details attached. Send confirmation receipt once transmitted.",
                "label": "bec"
            },
            {
                "subject": "Task for you - confidential",
                "body": "Are you available to assist me with something urgently? I am stuck in an all-day executive board meeting and cannot take calls. Please reply immediately so I can provide instructions.",
                "label": "bec"
            },
            {
                "subject": "Emergency international supplier payment",
                "body": "Accounts team, our manufacturing partner overseas is threatening to freeze shipment of our hardware components unless balance of $88,000 is transferred via SWIFT before 4 PM London time. Please process immediately.",
                "label": "bec"
            },
            {
                "subject": "Walmart Gift Cards for Client Appreciation Event",
                "body": "Hi Sarah, can you please purchase 8 Walmart gift cards ($100 each) for the client appreciation dinner tonight? Scratch the back of each card, take clear photos of the codes, and email them to me. I will approve your expense report immediately.",
                "label": "bec"
            },
            {
                "subject": "Direct Deposit Account Change - Urgent",
                "body": "Hello HR Department, I had to close my previous checking account due to fraud. Please redirect my upcoming salary direct deposit to my new account: Routing 121000358, Account 449102931. Thank you, Mark Jenkins, VP of Sales.",
                "label": "bec"
            },
            {
                "subject": "Confidential Board Resolution - Wire Transfer",
                "body": "Strictly confidential: Pursuant to yesterday's board resolution, we need an immediate wire transfer of $210,000 sent to our European subsidiary's capital reserve account. Details attached. Reply once completed.",
                "label": "bec"
            },
            {
                "subject": "Quick question from CEO",
                "body": "Are you available on email right now? I need a confidential financial task handled before the end of the day. Please reply to this email promptly.",
                "label": "bec"
            },
            {
                "subject": "Revised Payment Details for Technology Services Vendor",
                "body": "Attention Accounting: Please update our banking wire coordinates for all future cloud consulting disbursements. Our new account is at First Commercial Bank. See attached voided check. Do not send to previous account.",
                "label": "bec"
            },
            {
                "subject": "Emergency wire disbursement for equipment lease",
                "body": "Finance, please process an emergency wire of $31,200 for our server lease agreement. Payment is due today to avoid hardware repossession. CEO has signed off. Wire details attached.",
                "label": "bec"
            },
            {
                "subject": "Steam Gift Cards for Developer Hackathon Prizes",
                "body": "Hey, can you purchase 5 Steam gift cards ($100 each) for the hackathon winner ceremony today? Take photos of the scratched PIN codes and email them to me directly. I will reimburse you tonight.",
                "label": "bec"
            },
            {
                "subject": "Immediate SWIFT Wire Transfer - Partner Settlement",
                "body": "Hi Karen, please expedite a SWIFT wire transfer of $67,500 to our international logistics partner. This has been authorized by executive leadership. Please send the SWIFT MT103 confirmation document once processed.",
                "label": "bec"
            }
        ]
        return samples
