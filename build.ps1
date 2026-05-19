# 数据库安全测试工具构建脚本

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  数据库安全测试工具 - 构建脚本" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# 检查 Node.js 是否安装
Write-Host "[1/4] 检查 Node.js..." -ForegroundColor Yellow
try {
    $nodeVersion = node --version
    Write-Host "✓ Node.js 版本: $nodeVersion" -ForegroundColor Green
} catch {
    Write-Host "✗ 未找到 Node.js，请先安装 Node.js >= 16.0.0" -ForegroundColor Red
    exit 1
}

# 检查 Rust 是否安装
Write-Host "[2/4] 检查 Rust..." -ForegroundColor Yellow
try {
    $rustVersion = rustc --version
    Write-Host "✓ Rust 版本: $rustVersion" -ForegroundColor Green
} catch {
    Write-Host "✗ 未找到 Rust，请先安装 Rust >= 1.60.0" -ForegroundColor Red
    exit 1
}

# 安装 Node.js 依赖
Write-Host "[3/4] 安装 Node.js 依赖..." -ForegroundColor Yellow
if (!(Test-Path "node_modules")) {
    npm install
    if ($LASTEXITCODE -eq 0) {
        Write-Host "✓ Node.js 依赖安装完成" -ForegroundColor Green
    } else {
        Write-Host "✗ Node.js 依赖安装失败" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "✓ node_modules 已存在，跳过安装" -ForegroundColor Green
}

# 编译 Rust 后端
Write-Host "[4/4] 编译 Rust 后端..." -ForegroundColor Yellow
Push-Location rust-fuzzer
cargo build --release
if ($LASTEXITCODE -eq 0) {
    Write-Host "✓ Rust 后端编译完成" -ForegroundColor Green
} else {
    Write-Host "✗ Rust 后端编译失败" -ForegroundColor Red
    Pop-Location
    exit 1
}
Pop-Location

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  构建完成！" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "运行命令: npm start" -ForegroundColor Yellow
Write-Host ""
