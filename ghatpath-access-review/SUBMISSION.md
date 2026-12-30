TASK 2: QUARTERLY USER ACCESS REVIEW

Company: Ghatpath Coach Lines Pvt Ltd (Fictional)
Review Date: 30 November 2026
Prepared By: Saphal Sunar


1. INTRODUCTION

As part of the quarterly user access review, I checked employee and contractor records against the accounts available in the Staff Directory, Booking Console, Finance System, and VPN.

The purpose of this review was to identify accounts that were still enabled even after an employee had left the organization or a contractor's approved access period had ended.

According to the company's access policy, an employee's access is allowed until 11:59:59 PM IST on their last working day (exit date). Similarly, a contractor's access is allowed until 11:59:59 PM IST on their approved access end date. After that, their accounts should be disabled.


2. REVIEW FINDINGS

The review identified 12 access violations involving 8 individuals. The affected accounts are listed below.

1. Aarti Deshpande (GCL-0181)
   System: VPN
   Finding: Account enabled after leaving. VPN activity detected on 15 and 21 November.
   Required Action: Immediate security escalation.

2. Aarti Deshpande (GCL-0181)
   System: Staff Directory
   Finding: Account enabled with post-exit login activity on 21 November.
   Required Action: Immediate security escalation.

3. Ashwini Ghorpade (GCL-0138)
   System: Booking Console
   Finding: Active account with login activity on 2 November, after leaving on 31 October.
   Required Action: Immediate security escalation.

4. Harshad Shaikh (GCL-0182)
   System: Finance System
   Finding: Active account with payment-creation permissions.
   Required Action: Disable within 1 working day.

5. Harshad Shaikh (GCL-0182)
   System: Staff Directory
   Finding: Directory account remains enabled.
   Required Action: Disable within 1 working day.

6. Harshad Shaikh (GCL-0182)
   System: VPN
   Finding: VPN account remains enabled.
   Required Action: Disable within 1 working day.

7. Madhuri Gavade (GCL-0037)
   System: VPN
   Finding: Account remains enabled and belongs to the admin group.
   Required Action: Disable within 1 working day.

8. Pallavi Hiremath (GCL-0049)
   System: Booking Console
   Finding: Account is locked but not disabled and retains refund permissions.
   Required Action: Disable within 1 working day.

9. Nikhil Ghorpade (GCL-0028)
   System: Booking Console
   Finding: Account remains active after the employee's exit.
   Required Action: Disable within 1 working day.

10. Seema Pujari (CTR-04)
    System: Staff Directory
    Finding: Contractor account remains enabled after contract expiry.
    Required Action: Disable within 1 working day and notify sponsor GCL-0154.

11. Seema Pujari (CTR-04)
    System: Booking Console
    Finding: Contractor account remains active after contract expiry.
    Required Action: Disable within 1 working day and notify sponsor GCL-0154.

12. Kailas Sawant (CTR-12)
    System: VPN
    Finding: Contractor account remains enabled after contract expiry.
    Required Action: Disable within 1 working day and notify sponsor GCL-0188.


3. HIGH-PRIORITY SECURITY CONCERNS

3.1 Aarti Deshpande (GCL-0181)

Aarti Deshpande's employment ended on 14 November 2026. However, her VPN account was still enabled after her exit.

The VPN records show two sessions starting after her employment ended:

1. 15 November 2026 at 00:35 IST.
2. 21 November 2026 at 22:10 IST.

Additionally, her Staff Directory account was still enabled and recorded a last login on 21 November 2026 at 22:11 IST.

Required Actions:

1. Escalate the matter to the security lead immediately as a possible security incident.
2. Disable all accounts associated with Aarti Deshpande.
3. Preserve all relevant VPN, directory, and authentication logs.
4. Retain the evidence for further investigation.
5. Do not contact the former employee regarding this incident.


3.2 Ashwini Ghorpade (GCL-0138)

Ashwini Ghorpade's employment ended on 31 October 2026. However, her Booking Console account was still active and recorded a login on 2 November 2026 at 10:12 IST.

This activity occurred after her employment ended and should be investigated as a possible security incident.

Required Actions:

1. Escalate the matter to the security lead immediately.
2. Disable all accounts associated with Ashwini Ghorpade.
3. Preserve the Booking Console login records and related logs.
4. Do not contact the former employee regarding this incident.


4. OTHER ACCESS VIOLATIONS

The following accounts also require attention and should be disabled within one working day.

4.1 Harshad Shaikh (GCL-0182)

Harshad Shaikh's employment ended on 16 October 2026. However, his Finance System, Directory, and VPN accounts were still enabled.

The Finance System account is particularly concerning because it has payment-creation permissions.

Required Actions:

1. Disable the Finance System account.
2. Disable the Staff Directory account.
3. Disable the VPN account.
4. Verify that all associated permissions have been removed.


4.2 Madhuri Gavade (GCL-0037)

Madhuri Gavade's employment ended on 30 September 2026, but her VPN account was still enabled and belonged to the admin group.

Required Actions:

1. Disable the VPN account within one working day.
2. Verify that administrative access has been removed.


4.3 Pallavi Hiremath (GCL-0049)

Pallavi Hiremath's employment ended on 30 October 2026. Her Booking Console account was still in a locked state and retained refund-related permissions.

A locked account is not the same as a disabled account because it may be unlocked and used again.

Required Actions:

1. Permanently disable the Booking Console account.
2. Remove the associated refund permissions.
3. Verify that the account cannot be reactivated for normal use.


4.4 Nikhil Ghorpade (GCL-0028)

Nikhil Ghorpade's employment ended on 14 August 2026, but his Booking Console account was still active.

Required Actions:

1. Disable the Booking Console account within one working day.
2. Verify that the account is no longer accessible.


5. CONTRACTOR ACCESS VIOLATIONS

5.1 Seema Pujari (CTR-04)

Seema Pujari's approved contractor access ended on 31 October 2026. However, her Staff Directory and Booking Console accounts were still enabled.

Required Actions:

1. Disable the Staff Directory account.
2. Disable the Booking Console account.
3. Inform her sponsor, GCL-0154.
4. Verify that all associated access has been removed.


5.2 Kailas Sawant (CTR-12)

Kailas Sawant's approved contractor access ended on 15 November 2026. However, his VPN account was still enabled.

Required Actions:

1. Disable the VPN account within one working day.
2. Inform his sponsor, GCL-0188.
3. Verify that the account is no longer accessible.


6. MESSAGE TO THE IT TEAM

Subject: Quarterly User Access Review Findings – 30 November 2026

Hello IT Team,

Thank you for sharing the access and employee records.

I have completed the quarterly user access review for 30 November 2026 by comparing the HR and contractor records with the accounts available in the Staff Directory, Booking Console, Finance System, and VPN.

The review identified 12 accounts belonging to former employees and contractors that are still enabled even though their employment or contract periods have ended.

The most serious concern is Aarti Deshpande's account. Her employment ended on 14 November, but her VPN account was used again on 15 November and 21 November. Her directory account also recorded activity on 21 November.

There is another concerning case involving Ashwini Ghorpade. Her employment ended on 31 October, but her Booking Console account was used on 2 November.

Both cases should be treated as potential security incidents. Please escalate them to the security lead immediately, disable all associated accounts, and preserve the relevant access logs and other evidence for investigation. Please do not contact either former employee regarding these findings.

For the remaining accounts, please complete the required disabling actions within one working day. Particular attention should be given to Harshad Shaikh's Finance System account, as it still has permissions to create payments.

The contractor accounts belonging to Seema Pujari and Kailas Sawant should also be disabled, and their respective sponsors should be informed.

Please confirm once the required actions have been completed.

Thank you for your cooperation.

Regards,
Saphal Sunar


7. REVIEW SUMMARY

The quarterly access review identified the following issues:

Total Findings: 12 account violations.

Individuals Affected: 8.

Immediate Security Escalation: 3 findings involving 2 former employees.

Standard Remediation: 9 findings involving the remaining accounts.

Evidence Preservation: Required for the two potential security incidents.

Contractor Sponsor Notification: Required for Seema Pujari and Kailas Sawant.

All identified accounts should be disabled according to the required priority and timeline. The IT team should verify the completion of each action and maintain proper records of the remediation process.


8. CONCLUSION

The quarterly user access review identified several accounts that remained active after employees had left the organization or contractors had completed their approved access periods.

The most critical findings involved Aarti Deshpande and Ashwini Ghorpade, whose accounts showed activity after their employment ended. These cases require immediate escalation and further security investigation.

Other findings included active Finance System, VPN, Directory, and Booking Console accounts belonging to former employees and contractors. Particular attention is required for accounts with administrative, payment-creation, and refund-related permissions.

This review highlights the importance of timely account deactivation, proper employee exit procedures, regular access monitoring, and coordination between HR and IT departments.

Performing quarterly access reviews helps reduce unauthorized access, prevent misuse of company resources, and strengthen the organization's overall cybersecurity posture.


9. SUPPORTING EVIDENCE AND DOCUMENTS

The following files support the findings and conclusions of this review:

1. findings.csv
   Contains 48 evidence-backed findings under AR-1 to AR-8 and SOD-1 to SOD-4.

2. identity_map.csv
   Contains the mapping of all 261 accounts to their respective individuals.

3. ESCALATION.md
   Contains the post-exit activity investigation memo, including exact IST timestamps and relevant log details.

4. ACCESS-REVIEW-REPORT.md
   Contains the complete access review report.

5. review.py
   Script used to reproduce the review findings.

The findings were checked using tools/check_findings.py, which returned 17 PASS and 0 FAIL results.

These supporting documents provide evidence for the identified access violations and help maintain accountability during the remediation process.