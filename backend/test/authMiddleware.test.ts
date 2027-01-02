import { describe, it } from 'mocha'
import { expect } from 'chai'
import type { Request, Response } from 'express'
import jwt from 'jsonwebtoken'
import JWT_SECRET from '../src/config/jwtConfig'
import { authenticateToken } from '../src/middleware/authMiddleware'

describe('Authentication Middleware', () => {
  it('should reject a request without a token', () => {
    const req = {
      headers: {},
    } as Request

    const res = {
      statusCode: 200,
      status(code: number) {
        this.statusCode = code
        return this
      },
      json(data: unknown) {
        return this
      },
    }

    let nextCalled = false

    authenticateToken(req, res as unknown as Response, () => {
      nextCalled = true
    })

    expect(res.statusCode).to.equal(401)
    expect(nextCalled).to.equal(false)
  })

  it('should reject an invalid token', () => {
    const req = {
      headers: {
        authorization: 'Bearer invalid-token',
      },
    } as Request

    const res = {
      statusCode: 200,
      status(code: number) {
        this.statusCode = code
        return this
      },
      json(data: unknown) {
        return this
      },
    }

    let nextCalled = false

    authenticateToken(req, res as unknown as Response, () => {
      nextCalled = true
    })

    expect(res.statusCode).to.equal(401)
    expect(nextCalled).to.equal(false)
  })

  it('should allow a request with a valid token', () => {
    const token = jwt.sign(
      { userId: 1 },
      JWT_SECRET,
      { expiresIn: '1h' },
    )

    const req = {
      headers: {
        authorization: `Bearer ${token}`,
      },
    } as Request & { userId?: number }

    const res = {
      status(code: number) {
        return this
      },
      json(data: unknown) {
        return this
      },
    }

    let nextCalled = false

    authenticateToken(req, res as unknown as Response, () => {
      nextCalled = true
    })

    expect(req.userId).to.equal(1)
    expect(nextCalled).to.equal(true)
  })
})
