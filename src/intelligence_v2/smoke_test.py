from .pipeline import analyze
if __name__=="__main__":
    samples=[
      ("Your KYC will be blocked today. Share OTP immediately to verify your account.",[]),
      ("Namaste, kal milte hain. Please bring the documents.",[]),
      ("A new local shop says visit https://example.com for details.",[]),
      ("Your parcel is held. Click https://example.com/track now.",["clicked_link"])
    ]
    for i,(msg,actions) in enumerate(samples,1):
        r=analyze(msg,user_actions=actions,enable_network=False)
        print(f"\nCASE {i}: {r.risk['verdict']}")
        print("Language:",r.language["language"],"Scripts:",r.language["scripts"])
        print("Indicators:",r.indicators)
        print("Intents:",r.layers["L3"].findings[0]["intents"])
        print("Advice:",r.response["recommended_steps"])
