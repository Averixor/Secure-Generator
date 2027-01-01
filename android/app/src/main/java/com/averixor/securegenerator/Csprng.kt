package com.averixor.securegenerator

import java.security.SecureRandom

object Csprng {
    private val random = SecureRandom()

    fun bytes(length: Int): ByteArray {
        val out = ByteArray(length)
        random.nextBytes(out)
        return out
    }

    fun uniform(exclusiveUpperBound: Int): Int {
        require(exclusiveUpperBound > 0)
        if (exclusiveUpperBound == 1) return 0
        val bound = exclusiveUpperBound.toLong() and 0xffffffffL
        val range = 0x100000000L
        val limit = range - (range % bound)
        while (true) {
            val value = random.nextInt().toLong() and 0xffffffffL
            if (value < limit) {
                return (value % bound).toInt()
            }
        }
    }

    fun <T> pick(items: List<T>): T {
        require(items.isNotEmpty())
        return items[uniform(items.size)]
    }

    fun <T> shuffle(items: MutableList<T>) {
        for (i in items.lastIndex downTo 1) {
            val j = uniform(i + 1)
            val tmp = items[i]
            items[i] = items[j]
            items[j] = tmp
        }
    }
}
