import pytest
from app import mailer
from app.database import engine_options, normalize_url


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in ['RESEND_API_KEY','MAIL_FROM','SMTP_HOST','SMTP_FROM','SENTINEL_PUBLIC_URL','SENTINEL_MAIL_SYNC']:
        monkeypatch.delenv(key, raising=False)


def test_provider_prefers_resend_and_requires_https(monkeypatch):
    assert mailer.provider() is None and not mailer.ready()
    monkeypatch.setenv('SMTP_HOST','smtp.example.test');monkeypatch.setenv('SMTP_FROM','SentinelAI <alerts@example.test>')
    assert mailer.provider()=='smtp'
    monkeypatch.setenv('RESEND_API_KEY','re_test_only')
    assert mailer.provider()=='resend'
    monkeypatch.setenv('SENTINEL_PUBLIC_URL','http://sentinel.example.test')
    assert not mailer.ready()
    monkeypatch.setenv('SENTINEL_PUBLIC_URL','https://sentinel.example.test/')
    assert mailer.ready()


def test_account_mail_links_and_escapes(monkeypatch):
    monkeypatch.setenv('SENTINEL_PUBLIC_URL','https://sentinel.example.test/')
    mail=mailer.account_mail('a@example.test','tok_123','invite','<b>Ann</b>')
    assert 'https://sentinel.example.test/?account_action=reset&token=tok_123' in mail.text
    assert '<b>Ann</b>' not in mail.html and '&lt;b&gt;Ann&lt;/b&gt;' in mail.html
    assert mail.subject.startswith('SentinelAI') and 'invited' in mail.subject


def test_resend_request_shape(monkeypatch):
    monkeypatch.setenv('RESEND_API_KEY','re_test_only');monkeypatch.setenv('MAIL_FROM','SentinelAI <alerts@example.test>')
    seen={}
    class Reply:
        status_code=200;text='{"id":"x"}'
    def post(url,headers,json,timeout):
        seen.update(url=url,headers=headers,json=json);return Reply()
    monkeypatch.setattr(mailer.httpx,'post',post)
    mail=mailer.Mail('to@example.test','Subject','text','<p>html</p>')
    assert mailer.deliver(mail,sleep=lambda s:None)
    assert seen['url']==mailer.RESEND_URL and seen['headers']['Authorization']=='Bearer re_test_only'
    assert seen['headers']['Idempotency-Key']==mail.idempotency_key
    assert seen['json']['to']==['to@example.test'] and seen['json']['from']=='SentinelAI <alerts@example.test>'


def test_delivery_retries_temporary_failures_only(monkeypatch):
    monkeypatch.setenv('RESEND_API_KEY','re_test_only');monkeypatch.setenv('MAIL_FROM','alerts@example.test')
    calls=[]
    def flaky(mail):
        calls.append(1)
        if len(calls)<3: raise mailer.MailError('busy')
    monkeypatch.setattr(mailer,'_send_resend',flaky)
    assert mailer.deliver(mailer.Mail('t@example.test','s','t','h'),sleep=lambda s:None) and len(calls)==3
    calls.clear()
    def rejected(mail):
        calls.append(1);raise mailer.MailError('domain not verified',retry=False)
    monkeypatch.setattr(mailer,'_send_resend',rejected)
    assert not mailer.deliver(mailer.Mail('t@example.test','s','t','h'),sleep=lambda s:None) and len(calls)==1


def test_supabase_urls_are_normalized():
    session=normalize_url('postgresql://postgres.ref:pw@aws-0-us-west-1.pooler.supabase.com:5432/postgres')
    assert session.startswith('postgresql+psycopg://') and session.endswith('sslmode=require')
    assert engine_options(session)['pool_size']==5
    transaction=normalize_url('postgres://postgres.ref:pw@aws-0-us-west-1.pooler.supabase.com:6543/postgres')
    assert engine_options(transaction)['connect_args']=={'prepare_threshold':None}
    assert normalize_url('sqlite:///x.db')=='sqlite:///x.db'
