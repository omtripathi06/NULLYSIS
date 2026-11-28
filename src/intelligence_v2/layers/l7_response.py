REPORTING_ROUTES = {
    "IN": {
        "fraud": "India: report financial cyber fraud promptly at https://cybercrime.gov.in/ or call 1930.",
        "message": "India: report suspicious communications through the Sanchar Saathi Chakshu route at https://sancharsaathi.gov.in/.",
    },
    "US": {
        "fraud": "United States: report scams and fraud to the FTC at https://reportfraud.ftc.gov/. USA.gov can direct you to a category-specific agency at https://www.usa.gov/where-report-scams.",
        "message": "United States: report suspicious scams to the FTC at https://reportfraud.ftc.gov/.",
    },
    "UK": {
        "fraud": "UK: report fraud or cyber crime through https://www.reportfraud.police.uk/. The site directs Scotland cases to Police Scotland.",
        "message": "UK: report suspicious messages, calls or websites through https://www.reportfraud.police.uk/reporting-a-fraud/.",
    },
    "GB": {
        "fraud": "United Kingdom: report fraud or cyber crime through https://www.reportfraud.police.uk/. The site directs Scotland cases to Police Scotland.",
        "message": "United Kingdom: report suspicious messages, calls or websites through https://www.reportfraud.police.uk/reporting-a-fraud/.",
    },
}

def respond(risk, intent, user_actions=None, country="IN"):
    actions=set(user_actions or [])
    exposures=actions-{"received_only"}
    country=(country or "OTHER").upper()
    steps=[]
    # Prioritize stopping active financial loss and account takeover.
    if "paid_money" in actions:
        steps.append("The payment may be at risk. Contact your bank or payment provider now using its official app or the number on your card. Ask whether they can stop or recall the transfer and secure affected accounts.")
    if "shared_upi_pin" in actions or "shared_otp" in actions:
        steps.append("The code or PIN may allow account access or a transaction. Contact the affected bank, payment provider or account service now through its official app/site or the number on your card. Ask them to block risky access and review activity.")
    if "entered_credentials" in actions:
        steps.append("Your login details may be exposed. From the official app or a trusted device, change the password, revoke active sessions, and enable multifactor authentication. Change it anywhere else you reused it.")
    if "shared_personal_info" in actions:
        steps.append("Your personal or identity details may be exposed. Contact the organisation that issued the document or account using its official website and ask what protection or replacement steps apply. Watch for identity misuse.")
    if "shared_payment_details" in actions:
        steps.append("Your card or banking details may be exposed. Contact the bank or card issuer now using its official app or the number on your card. Ask them to freeze or replace the exposed payment method and review recent transactions.")
    if "installed_apk" in actions:
        steps.append("Treat the device as potentially exposed. Disconnect it from sensitive accounts, contact your bank from another trusted device if banking apps were accessible, and get help removing the app before using the device for payments.")
    if "clicked_link" in actions:
        steps.append("Close the page and do not enter more information or download anything. If you entered a password, payment detail, or installed a file, follow the matching recovery steps above.")
    if not exposures:
        steps.extend(["Do not click links, call numbers in the message, share codes/PINs, install files, or pay.","Verify the request through the organisation’s official app or a contact channel you obtain independently."])
    else:
        steps.append("Preserve the original message, sender/contact details, screenshots, timestamps and transaction references. Do not post personal details publicly.")

    has_exposure=bool(exposures)
    suspicious=risk.get("severity") in {"high","elevated","caution"}
    if has_exposure or suspicious:
        route=REPORTING_ROUTES.get(country)
        if route:
            if "paid_money" in actions or "shared_otp" in actions or "shared_upi_pin" in actions or "entered_credentials" in actions:
                steps.append(route["fraud"])
            elif suspicious:
                steps.append(route["message"])
        elif country not in {"OTHER",""}:
            steps.append("Use your country’s official cybercrime or consumer-protection reporting service; this app does not have a verified route for that location.")
    if not steps:
        steps=["No action is indicated by the selected exposure state. If anything changes, choose the actions you took to see recovery steps."]
    return {"country":country,"user_actions":sorted(actions),"recommended_steps":steps,
            "priority_order":"urgent_account_and_payment_actions_first",
            "basis":"Rule-based safety guidance based on the actions reported and the assessment. Reporting routes are provided only for selected jurisdictions; verify the site address before submitting personal information."}
