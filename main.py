from fastapi import FastAPI, Response
from pydantic import BaseModel
from jose import jwt, JWTError

app = FastAPI()

# Load the public key once when the server starts
with open("public_key.pem", "r") as f:
    PUBLIC_KEY = f.read()

ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-clkangxm.apps.exam.local"

class TokenRequest(BaseModel):
    token: str

@app.post("/verify")
def verify_token(body: TokenRequest, response: Response):
    try:
        # jwt.decode does ALL the checking in one call:
        # - signature (using PUBLIC_KEY + algorithm)
        # - expiry (exp) -- built in, automatic
        # - audience (aud) -- built in, just pass it
        # - issuer (iss) -- built in, just pass it
        claims = jwt.decode(
            body.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
        )

        return {
            "valid": True,
            "email": claims.get("email"),
            "sub": claims.get("sub"),
            "aud": claims.get("aud"),
        }

    except JWTError:
        # Any failure (bad signature, expired, wrong audience,
        # wrong issuer, tampered payload) lands here
        response.status_code = 401
        return {"valid": False}