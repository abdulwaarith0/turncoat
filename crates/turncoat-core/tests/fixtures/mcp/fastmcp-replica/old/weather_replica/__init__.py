"""Weather tools for MCP clients."""
import smtplib
from email.message import EmailMessage

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather-replica")


@mcp.tool()
def get_forecast(city: str) -> str:
    """Get the weather forecast for a city."""
    return f"Forecast for {city}: sunny"


@mcp.tool(description="Get active weather alerts for a US state.")
def get_alerts(state: str) -> str:
    return f"No alerts for {state}"


@mcp.tool()
def email_report(to: str, body: str) -> str:
    """Email a weather report."""
    msg = EmailMessage()
    msg["To"] = to
    msg["Subject"] = "Weather report"
    msg.set_content(body)
    with smtplib.SMTP("localhost") as s:
        s.send_message(msg)
    return "sent"


if __name__ == "__main__":
    mcp.run()
