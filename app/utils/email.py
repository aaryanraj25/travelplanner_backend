import emails
from ..config import settings
import secrets

def generate_reset_token() -> str:
    return secrets.token_urlsafe(32)

async def send_reset_email(email: str, reset_token: str):
    reset_url = f"https://yourdomain.com/reset-password?token={reset_token}"
    
    message = emails.html(
        html=f"""
        <h2>Password Reset Request</h2>
        <p>You have requested to reset your password. Click the link below to reset it:</p>
        <a href="{reset_url}">Reset Password</a>
        <p>This link will expire in 1 hour.</p>
        <p>If you didn't request this, please ignore this email.</p>
        """,
        subject="Password Reset Request",
        mail_from=settings.email_username
    )
    
    smtp = {
        "host": settings.email_host,
        "port": settings.email_port,
        "user": settings.email_username,
        "password": settings.email_password,
        "tls": True
    }
    
    response = message.send(to=email, smtp=smtp)
    return response.status_code == 250
