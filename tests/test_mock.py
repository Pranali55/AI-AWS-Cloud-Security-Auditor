from app.auditors.mock import run_mock
def test_mock_findings():
    x=run_mock("ap-south-1")
    assert len(x)>=4
    assert any(i["severity"]=="Critical" for i in x)
