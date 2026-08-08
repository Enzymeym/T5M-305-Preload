/*
 * 作者：酶游明 (Enzymeym)
 * 酷安：Enzymeym
 * 项目：popsicle - su 守护进程嵌入段
 * 适配：T5M (dash) / aarch64
 * 许可证：仅供安全研究与教育用途，禁止非法使用
 */
.section .rodata
.balign 16

.global embedded_su_start
.type embedded_su_start, %object
embedded_su_start:
.incbin "build/embed/su_daemon_aarch64_pie"

.global embedded_su_end
.type embedded_su_end, %object
embedded_su_end:
.byte 0
