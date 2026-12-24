const {chromium} = require('playwright')
const assert = require('node:assert/strict')
const origin = process.env.ORIGIN
const path = '/attestation/challenge/contact'
async function test(browser) {
  const context = await browser.newContext({ignoreHTTPSErrors:true})
  const widget = route =>
    route.fulfill({contentType:'application/javascript',body:`
      const input = document.createElement('input')
      input.type = 'hidden'
      input.name = 'cf-turnstile-response'
      input.value = crypto.randomUUID()
      document.querySelector('form').append(input)
      ready()`})
  await context.route('https://challenges.cloudflare.com/turnstile/v0/api.js',widget)
  const page = await context.newPage()
  page.setDefaultTimeout(5000)
  const contact = origin+'/contact/'
  const first = await page.goto(contact)
  assert.equal(first.url(),origin+path)
  assert.equal(first.status(),200)
  assert.equal(first.headers()['cache-control'],'no-store')
  assert.equal(first.headers()['referrer-policy'],'same-origin')
  assert.match(first.headers()['content-security-policy'],/frame-ancestors 'none'/)
  const redirect = await first.request().redirectedFrom().response()
  assert.equal(redirect.status(),303)
  assert.equal(redirect.headers().location, origin+path)
  const complete = async () => {
    const done = page.waitForResponse(r=>r.url()===origin+path+'/complete')
    await page.click('button')
    const r = await done
    assert.equal(r.status(),303)
    assert.equal(r.headers()['cache-control'],'no-store')
    assert.doesNotMatch(await r.headerValue('set-cookie'),/domain=/i)
    assert.equal(r.headers().location,'/contact/')
    await page.waitForURL(contact)
  }
  await complete()
  const [cookie] = await context.cookies()
  assert.equal(cookie.name,'__Host-attestation-contact')
  assert.equal(cookie.domain,'localhost')
  assert.ok(cookie.secure && cookie.httpOnly && cookie.sameSite==='Strict' && cookie.path==='/')
  assert.equal((await page.reload()).headers()['cache-control'],'no-store')
  const api = (action,headers={},credentials='same-origin') =>
    page.evaluate(async ({action,headers,credentials}) => (await fetch('/api/v1/'+action,
      {method:'POST',headers,credentials})).status, {action,headers,credentials})
  const bearer = async audience => {
    const res = await page.evaluate(async audience => (await fetch('/attestation/api/v1/exchange', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({appId:'site',audience,proof:crypto.randomUUID()})
    })).json(), audience)
    assert.ok(res.token)
    return {'X-Attestation-Token':res.token}
  }
  const dual = await bearer('validate')
  assert.equal(await api('validate',dual),403)
  assert.equal(await api('sendmail',dual),403)
  assert.equal(await api('validate',dual,'omit'),200)
  assert.equal(await api('legacy',await bearer('legacy')),200)
  assert.equal(await api('validate',{'X-Attestation-App-ID':'caller','X-Attestation-Verified':'false'}),200)
  const tab = await context.newPage()
  await tab.goto(contact)
  assert.equal(tab.url(),contact)
  const sibling = 'https://localhost:444/'
  await tab.route(sibling, route=>route.fulfill({contentType:'text/html',body:'<a href="'+contact+'">Contact</a>'}))
  await tab.goto(sibling)
  await tab.click('a')
  assert.equal(tab.url(),contact)
  const foreign = origin.replace('localhost','127.0.0.1')
  await tab.goto(foreign)
  for (const form of [false,true]) {
    const response = tab.waitForResponse(r=>r.url()===origin+'/api/v1/sendmail')
    await tab.evaluate(({form,url})=>{
      if (!form) { fetch(url,{method:'POST',mode:'no-cors',credentials:'include'}).catch(()=>{}); return }
      const f=document.createElement('form')
      f.method='post'
      f.action=url
      document.body.append(f)
      f.submit()
    },{form,url:origin+'/api/v1/sendmail'})
    assert.equal((await response).status(),403)
  }
  await tab.waitForURL(origin+"/api/v1/sendmail")
  await tab.goto(foreign)
  await tab.evaluate(url=>location.href=url,contact)
  await tab.waitForURL(origin+path)
  await tab.close()
  await page.click('button')
  await page.waitForFunction(()=>document.querySelector('output').textContent==='200 200 ')
  assert.equal(await api('sendmail'),401)
  await page.goto(origin)
  await page.goBack()
  await page.goForward()
  await page.goto(contact)
  assert.equal(page.url(),origin+path)
  await complete()
  assert.equal(await api('sendmail',{'X-Fixture-Fail':'yes'}),500)
  assert.equal(await api('sendmail'),401)
  for (const uri of ['/attestation/api/v1/verify/sendmail','/attestation/api/v1/authorize/contact',
    '/attestation/api/v1/introspect','/attestation/admin','/backend','/api/v1/sendmail/',
    path+'/complete',path+'/unknown','/contact','/readyz']) {
    assert.equal((await context.request.get(origin+uri)).status(),404,uri)
  }
  for (const uri of ['/api/v1/sendmail/','/api/v1/sendmail%252F','/api/v1/sendmail%2F']) {
    assert.ok((await context.request.post(origin+uri)).status()>=400)
  }
  assert.equal((await context.request.post(contact)).status(),404)
  assert.equal((await context.request.get(contact)).status(),403)
  const off = await browser.newPage({javaScriptEnabled:false,ignoreHTTPSErrors:true})
  await off.goto(contact)
  assert.ok(await off.isVisible('noscript'))
  assert.equal(await off.isVisible('button'),false)
  await off.close()
  await context.clearCookies()
  const fs = require('node:fs')
  const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'ag-browser-'))
  fs.mkdirSync(dir+'/Default')
  fs.writeFileSync(dir+'/Default/Preferences',JSON.stringify({
    profile:{default_content_setting_values:{cookies:2}}
  }))
  const blocked = await chromium.launchPersistentContext(dir,{channel:'chromium',ignoreHTTPSErrors:true})
  try {
    await blocked.route('https://challenges.cloudflare.com/turnstile/v0/api.js',widget)
    const disabled = await blocked.newPage()
    disabled.setDefaultTimeout(5000)
    let submissions=0
    disabled.on('request', r=>{if(r.method()==='POST') submissions++})
    await disabled.goto(contact)
    await disabled.click('button')
    await disabled.waitForURL(origin+path)
    await disabled.waitForTimeout(500)
    assert.equal(submissions,1)
    assert.equal((await blocked.cookies()).length,0)
    assert.ok(await disabled.isVisible('button'))
  } finally {
    await blocked.close()
    fs.rmSync(dir,{recursive:true})
  }
  await page.goto(contact)
  await complete()
  await page.waitForTimeout(61000)
  assert.equal(await api('validate'),401)
  await page.reload()
  assert.equal(page.url(),origin+path)
  console.log('HTTPS browser checks passed')
}
;(async()=>{const b=await chromium.launch();try{await test(b)}finally{await b.close()}})()
