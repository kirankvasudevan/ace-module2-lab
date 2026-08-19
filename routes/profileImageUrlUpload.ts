/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4Values (a: number, b: number, c: number, d: number): boolean {
  if (a === 0) return true
  if (a === 10) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 0 && c === 0) return true
  if (a === 192 && b === 0 && c === 2) return true
  if (a === 192 && b === 88 && c === 99) return true
  if (a === 192 && b === 168) return true
  if (a === 198 && b >= 18 && b <= 19) return true
  if (a === 198 && b === 51 && c === 100) return true
  if (a === 203 && b === 0 && c === 113) return true
  if (a >= 224) return true
  return false
}

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length === 4 && !parts.some(isNaN)) {
    return isPrivateIPv4Values(parts[0], parts[1], parts[2], parts[3])
  }
  return false
}

function isPrivateIp (ip: string): boolean {
  const ipLower = ip.toLowerCase().trim()
  if (isPrivateIPv4(ipLower)) {
    return true
  }
  if (ipLower === '::1' || ipLower === '::' || ipLower === '0:0:0:0:0:0:0:1' || ipLower === '0:0:0:0:0:0:0:0') {
    return true
  }
  if (ipLower.startsWith('fe8') || ipLower.startsWith('fe9') || ipLower.startsWith('fea') || ipLower.startsWith('feb') || ipLower.startsWith('ff') || ipLower.startsWith('fc') || ipLower.startsWith('fd')) {
    return true
  }
  if (ipLower.startsWith('::ffff:')) {
    const ipv4Part = ipLower.substring(7)
    if (ipv4Part.includes('.')) {
      return isPrivateIPv4(ipv4Part)
    } else {
      const parts = ipv4Part.split(':')
      if (parts.length === 2) {
        const high = parseInt(parts[0], 16)
        const low = parseInt(parts[1], 16)
        if (!isNaN(high) && !isNaN(low)) {
          const a = (high >> 8) & 0xff
          const b = high & 0xff
          const c = (low >> 8) & 0xff
          const d = low & 0xff
          return isPrivateIPv4Values(a, b, c, d)
        }
      }
    }
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    const hostname = parsedUrl.hostname.toLowerCase()
    
    // Quick local checks
    if (hostname === 'localhost' || hostname === 'localhost.localdomain' || hostname.endsWith('.localhost')) {
      return false
    }
    
    let ip: string
    try {
      const lookup = await dns.lookup(hostname, { all: false })
      ip = lookup.address
    } catch (err) {
      return false
    }
    
    return !isPrivateIp(ip)
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url !== 'string') {
        res.status(400)
        next(new Error('Invalid image URL format'))
        return
      }
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const isSafe = await isSafeUrl(url)
          if (!isSafe) {
            res.status(400)
            next(new Error('Blocked unsafe URL retrieval'))
            return
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
