from django.http import JsonResponse


def export(request, pk):
    return JsonResponse({"pk": pk})
