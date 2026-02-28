require('dotenv').config()

const fastify = require('fastify')({ logger: true })
const bcrypt = require('bcrypt')
const { PrismaClient } = require('@prisma/client')
const { z } = require('zod')

const prisma = new PrismaClient()

/* =============================
   PLUGINS
============================= */

// Security headers
fastify.register(require('@fastify/helmet'))

// CORS
fastify.register(require('@fastify/cors'), {
  origin: true
})

// JWT with expiration
fastify.register(require('@fastify/jwt'), {
  secret: process.env.JWT_SECRET,
  sign: {
    expiresIn: '15m'
  }
})

// Rate limit (global basic protection)
fastify.register(require('@fastify/rate-limit'), {
  max: 100,
  timeWindow: '1 minute'
})

/* =============================
   MIDDLEWARES
============================= */

// Authenticate user (Confidentiality)
async function authenticate(request, reply) {
  console.log("AUTH HEADER:", request.headers.authorization)

  try {
    await request.jwtVerify()
    console.log("TOKEN VALID, USER:", request.user)
  } catch (err) {
    console.log("JWT ERROR:", err.message)
    return reply.code(401).send({ message: 'Unauthorized' })
  }
}

// Role-based authorization
function authorizeRole(role) {
  return async function (request, reply) {
    if (request.user.role !== role) {
      return reply.code(403).send({ message: 'Forbidden' })
    }
  }
}

/* =============================
   VALIDATION SCHEMAS (Integrity)
============================= */

const registerSchema = z.object({
  name: z.string().min(3),
  email: z.string().email(),
  password: z.string().min(8),
  role: z.enum(['ADMIN', 'DOCTOR', 'PATIENT'])
})

const medicalRecordSchema = z.object({
  diagnosis: z.string().min(3),
  prescription: z.string().min(3),
  patientId: z.number()
})

/* =============================
   ROUTES
============================= */

// Health check
fastify.get('/', async () => {
  return { message: 'Health API Running Securely 🚀' }
})

/* =============================
   AUTH ROUTES
============================= */

// REGISTER
fastify.post('/register', async (req, reply) => {
  try {
    const parsed = registerSchema.parse(req.body)

    const existingUser = await prisma.user.findUnique({
      where: { email: parsed.email }
    })

    if (existingUser) {
      return reply.code(400).send({ message: 'Email already registered' })
    }

    const hash = await bcrypt.hash(parsed.password, 12)

    await prisma.user.create({
      data: {
        name: parsed.name,
        email: parsed.email,
        password: hash,
        role: parsed.role
      }
    })

    return { message: 'User created successfully' }

  } catch (err) {
    return reply.code(400).send({ error: err.message })
  }
})


// LOGIN (rate limit stronger for this route)
fastify.post('/login', {
  config: {
    rateLimit: {
      max: 5,
      timeWindow: '1 minute'
    }
  }
}, async (req, reply) => {

  const { email, password } = req.body

  const user = await prisma.user.findUnique({
    where: { email }
  })

  if (!user) {
    return reply.code(401).send({ message: 'Invalid credentials' })
  }

  const match = await bcrypt.compare(password, user.password)

  if (!match) {
    return reply.code(401).send({ message: 'Invalid credentials' })
  }

  const token = fastify.jwt.sign({
    id: user.id,
    role: user.role
  })

  return { token }
})

/* =============================
   MEDICAL RECORD (Protected)
============================= */

fastify.post(
  '/medical-record',
  {
    preHandler: [authenticate, authorizeRole('DOCTOR')]
  },
  async (req, reply) => {
    try {
      const parsed = medicalRecordSchema.parse(req.body)

      const record = await prisma.medicalRecord.create({
        data: {
          diagnosis: parsed.diagnosis,
          prescription: parsed.prescription,
          patientId: parsed.patientId,
          doctorId: req.user.id
        }
      })

      return record

    } catch (err) {
      return reply.code(400).send({ error: err.message })
    }
  }
)

fastify.get(
  '/medical-record',
  {
    preHandler: [authenticate]
  },
  async (req, reply) => {

    const user = req.user

    // ADMIN bisa lihat semua
    if (user.role === "ADMIN") {
      const records = await prisma.medicalRecord.findMany({
        include: {
          patient: true,
          doctor: true
        }
      })
      return records
    }

    // DOCTOR lihat yang dia buat
    if (user.role === "DOCTOR") {
      const records = await prisma.medicalRecord.findMany({
        where: { doctorId: user.id },
        include: {
          patient: true
        }
      })
      return records
    }

    // PATIENT lihat miliknya sendiri
    if (user.role === "PATIENT") {
      const records = await prisma.medicalRecord.findMany({
        where: { patientId: user.id },
        include: {
          doctor: true
        }
      })
      return records
    }

    return reply.code(403).send({ message: "Forbidden" })
  }
)

/* =============================
   START SERVER
============================= */

const start = async () => {
  console.log("JWT_SECRET:", process.env.JWT_SECRET)
  try {
    await fastify.listen({ port: 3000 })
  } catch (err) {
    fastify.log.error(err)
    process.exit(1)
  }
}

start()