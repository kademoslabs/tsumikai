<?php

namespace App\Http\Controllers;

use App\Models\Export;
use Illuminate\Http\JsonResponse;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Gate;

class ExportController extends Controller
{
    public function __construct()
    {
        // Controller-level registration: authentication applies to every action
        // except the one that is deliberately public. This needs the framework's base
        // controller, imported above: the Laravel 11 skeleton's own Controller is empty.
        $this->middleware('auth:sanctum')->except('publicSummary');
    }

    public function publicSummary(): JsonResponse
    {
        // Intentionally excluded from the controller's auth middleware.
        return response()->json(['count' => Export::count()]);
    }

    public function mine(): JsonResponse
    {
        // Authentication comes only from the controller constructor.
        return response()->json(['exports' => $this->scopeToTenant(Export::query())->get()]);
    }

    public function show(Export $export): JsonResponse
    {
        // Authentication is declared on the route; scope is enforced here.
        return response()->json($this->scopeToTenant(Export::query())->findOrFail($export->id));
    }

    public function index(): JsonResponse
    {
        // Authentication is inherited from the route group.
        return response()->json($this->scopeToTenant(Export::query())->get());
    }

    public function destroy(Export $export)
    {
        // Privileged: the route adds `can:delete,export` on top of the group's
        // auth middleware. Whether the policy actually denies a normal user is
        // decided at runtime and needs a passing Feature test.
        Gate::authorize('delete', $export);
        $this->scopeToTenant(Export::query())->whereKey($export->id)->delete();

        return response()->noContent();
    }

    private function scopeToTenant($query)
    {
        return $query->where('tenant_id', auth()->user()->tenant_id);
    }
}
