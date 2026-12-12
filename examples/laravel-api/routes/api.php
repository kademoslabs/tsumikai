<?php

use App\Http\Controllers\ExportController;
use Illuminate\Support\Facades\Route;

// Public liveness probe. No middleware is registered here or in a controller.
Route::get('/health', fn () => response()->json(['status' => 'ok']));

// Intentionally public: ExportController excludes `publicSummary` from the
// authentication middleware it registers in its constructor.
Route::get('/exports/public-summary', [ExportController::class, 'publicSummary']);

// Controller-only authentication: this declaration has no middleware. The
// control is registered in ExportController::__construct(), outside this file.
Route::get('/exports/mine', [ExportController::class, 'mine']);

// Route-level authentication: declared on this route declaration.
Route::get('/exports/{export}', [ExportController::class, 'show'])->middleware('auth:sanctum');

// Group-level authentication: inherited by every route in this group.
// The DELETE route adds authorisation for a privileged operation.
Route::prefix('admin')->middleware(['auth:sanctum'])->group(function () {
    Route::get('/exports', [ExportController::class, 'index']);
    Route::delete('/exports/{export}', [ExportController::class, 'destroy'])
        ->middleware('can:delete,export');
});
