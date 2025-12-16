const express = require('express')
const cors = require('cors')
const dotenv = require('dotenv')
const crypto = require('crypto')
const { createDAVClient, createCalendarObject } = require('tsdav')

dotenv.config()

const app = express()
app.use(cors())
app.use(express.json())

// Временное хранилище (login -> encrypted password)
const storage = new Map()

const ENCRYPTION_KEY = crypto
  .createHash('sha256')
  .update(process.env.SECRET_KEY)
  .digest()

function encrypt(text) {
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv('aes-256-cbc', ENCRYPTION_KEY, iv)
  let encrypted = cipher.update(text, 'utf8', 'hex')
  encrypted += cipher.final('hex')
  return iv.toString('hex') + ':' + encrypted
}

function decrypt(data) {
  const [ivHex, encrypted] = data.split(':')
  const iv = Buffer.from(ivHex, 'hex')
  const decipher = crypto.createDecipheriv('aes-256-cbc', ENCRYPTION_KEY, iv)
  let decrypted = decipher.update(encrypted, 'hex', 'utf8')
  decrypted += decipher.final('utf8')
  return decrypted
}

// Проверка, есть ли пароль приложения
app.get('/api/status/:login', (req, res) => {
  const { login } = req.params
  res.json({ hasPassword: storage.has(login) })
})

// Сохранение App-specific password
app.post('/api/app-password', (req, res) => {
  const { login, appPassword } = req.body
  const encrypted = encrypt(appPassword)
  storage.set(login, encrypted)
  res.json({ ok: true })
})

// Получение календарей
app.get('/api/calendars/:login', async (req, res) => {
  const { login } = req.params
  if (!storage.has(login)) return res.status(403).json({ error: 'No password' })
  const password = decrypt(storage.get(login))

  try {
    const client = await createDAVClient({
      serverUrl: 'https://caldav.icloud.com',
      credentials: { username: login, password },
      authMethod: 'Basic',
      defaultAccountType: 'caldav',
    })

    const cals = await client.fetchCalendars()
    const calendars = cals.map(c => ({
      name: c.displayName,
      url: c.url || c.href || c.data?.href,
    }))

    res.json(calendars)
  } catch (err) {
    console.error(err)
    res.status(500).json({ error: 'Failed to fetch calendars' })
  }
})

// Создание события
app.post('/api/calendars/:login/events', async (req, res) => {
  const { login } = req.params
  const { calendarUrl, summary, description, start, end, location } = req.body

  if (!storage.has(login)) {
    return res.status(403).json({ error: 'No app-password for this login' })
  }
  if (!calendarUrl || !summary || !start || !end) {
    return res.status(400).json({ error: 'Missing required fields' })
  }

  const password = decrypt(storage.get(login))

  try {
    const client = await createDAVClient({
      serverUrl: 'https://caldav.icloud.com',
      credentials: { username: login, password },
      authMethod: 'Basic',
      defaultAccountType: 'caldav',
    })

    const cals = await client.fetchCalendars()
    const calendar = cals.find(c => c.url === calendarUrl)
    if (!calendar) return res.status(404).json({ error: 'Calendar not found' })

    const formatDate = dateStr => {
      const d = new Date(dateStr)
      if (isNaN(d.getTime())) throw new Error('Invalid date: ' + dateStr)
      return d.toISOString().replace(/[-:]/g, '').split('.')[0] + 'Z'
    }

    const iCalString = `
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:${Date.now()}-${login}@icloud
DTSTAMP:${formatDate(new Date())}
DTSTART:${formatDate(start)}
DTEND:${formatDate(end)}
SUMMARY:${summary}
DESCRIPTION:${description || ''}
LOCATION:${location || ''}
END:VEVENT
END:VCALENDAR
    `.trim()

    const fileName = `${Date.now()}-${Math.random().toString(36).substring(2, 10)}.ics`

    await createCalendarObject({
      calendar,
      filename: fileName,
      iCalString,
      headers: {
        Authorization: 'Basic ' + Buffer.from(`${login}:${password}`).toString('base64'),
      },
    })

    res.json({ ok: true })
  } catch (err) {
    console.error('Failed to create event:', err)
    res.status(500).json({ error: 'Failed to create event', details: err.message })
  }
})

app.listen(3000, () => {
  console.log('Server running on http://localhost:3000')
})
