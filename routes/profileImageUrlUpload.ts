/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length === 4) {
    const [o1, o2, o3, o4] = parts
    if (o1 === 127) return true
    if (o1 === 10) return true
    if (o1 === 172 && (o2 >= 16 && o2 <= 31)) return true
    if (o1 === 192 && o2 === 168) return true
    if (o1 === 169 && o2 === 254) return true
    if (o1 === 0) return true
    if (o1 === 100 && (o2 >= 64 && o2 <= 127)) return true
    if (o1 === 192 && o2 === 0 && o3 === 0) return true
    if (o1 === 192 && o2 === 0 && o3 === 2) return true
    if (o1 === 198 && (o2 >= 18 && o2 <= 19)) return true
    if (o1 === 198 && o2 === 51 && o3 === 100) return true
    if (o1 === 203 && o2 === 0 && o3 === 113) return true
    if (o1 >= 224 && o1 <= 239) return true
    if (o1 >= 240) return true
  }
  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const lowerIp = ip.toLowerCase().trim()
  if (lowerIp === '::' || lowerIp === '0:0:0:0:0:0:0:0') return true
  if (lowerIp === '::1' || lowerIp === '0:0:0:0:0:0:0:1') return true
  const ipv4MappedRegex = /^(?:::ffff:|0000:0000:0000:0000:0000:ffff:)(.+)$/i
  const match = lowerIp.match(ipv4MappedRegex)
  if (match !== null) {
    return isPrivateIPv4(match[1])
  }
  const ipv4CompatRegex = /^::(\d+\.\d+\.\d+\.\d+)$/i
  const compatMatch = lowerIp.match(ipv4CompatRegex)
  if (compatMatch !== null) {
    return isPrivateIPv4(compatMatch[1])
  }
  if (lowerIp.startsWith('fc') || lowerIp.startsWith('fd')) {
    const thirdChar = lowerIp.charAt(2)
    if (thirdChar === ':' || (thirdChar >= '0' && thirdChar <= 'f')) return true
  }
  if (lowerIp.startsWith('fe8') || lowerIp.startsWith('fe9') || lowerIp.startsWith('fea') || lowerIp.startsWith('feb')) {
    const fourthChar = lowerIp.charAt(3)
    if (fourthChar === ':' || (fourthChar >= '0' && fourthChar <= 'f')) return true
  }
  if (lowerIp.startsWith('ff')) {
    const thirdChar = lowerIp.charAt(2)
    if (thirdChar === ':' || (thirdChar >= '0' && thirdChar <= 'f')) return true
  }
  return false
}

function isPrivateIP (ip: string): boolean {
  if (net.isIPv4(ip)) {
    return isPrivateIPv4(ip)
  } else if (net.isIPv6(ip)) {
    return isPrivateIPv6(ip)
  }
  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          let parsedUrl: URL
          try {
            parsedUrl = new URL(url)
          } catch (err) {
            throw new Error('Blocked unsafe/private URL')
          }

          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('Blocked unsafe/private URL')
          }

          let hostname = parsedUrl.hostname
          if (hostname.startsWith('[') && hostname.endsWith(']')) {
            hostname = hostname.slice(1, -1)
          }

          let addresses: Array<{ address: string, family: number }> = []
          try {
            addresses = await dns.lookup(hostname, { all: true })
          } catch (dnsErr) {
            // Let the flow continue; if DNS fails to resolve completely,
            // fetch(url) will fail naturally without SSRF risk.
          }

          for (const addr of addresses) {
            if (isPrivateIP(addr.address)) {
              throw new Error('Blocked unsafe/private URL')
            }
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
        } catch (error: any) {
          if (error instanceof Error && error.message === 'Blocked unsafe/private URL') {
            next(error)
            return
          }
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
