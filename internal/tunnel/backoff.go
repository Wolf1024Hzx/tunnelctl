package tunnel

import (
	"math/rand"
	"time"
)

const jitterFraction = 0.2

// Backoff 生成带 ±20% 抖动的指数退避延迟：从 base 起步，每次连续失败翻倍，
// 封顶 max；连接稳定足够久后调用 Reset 复位。
type Backoff struct {
	base      time.Duration
	max       time.Duration
	current   time.Duration
	attempts  int
	randFloat func() float64 // 取值在 [-1, 1)；测试可注入
}

// NewBackoff 创建从 base 起步、封顶 max 的退避器。
func NewBackoff(base, max time.Duration) *Backoff {
	if base <= 0 {
		base = time.Second
	}
	if max < base {
		max = base
	}
	return &Backoff{
		base:      base,
		max:       max,
		randFloat: func() float64 { return rand.Float64()*2 - 1 },
	}
}

// Next 返回下一次尝试前的等待时长。
func (b *Backoff) Next() time.Duration {
	b.attempts++
	switch {
	case b.current == 0:
		b.current = b.base
	case b.current < b.max:
		b.current *= 2
		if b.current > b.max {
			b.current = b.max
		}
	}

	delay := b.current
	if b.randFloat != nil {
		delay += time.Duration(float64(delay) * jitterFraction * b.randFloat())
	}
	if delay < 0 {
		return 0
	}
	return delay
}

// Attempt 返回自上次 Reset 以来产生的等待次数。
func (b *Backoff) Attempt() int { return b.attempts }

// Reset 把退避器复位到 base 延迟。
func (b *Backoff) Reset() {
	b.current = 0
	b.attempts = 0
}
